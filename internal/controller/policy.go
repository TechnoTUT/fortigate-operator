package controller

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/TechnoTUT/fortigate-operator/api/v1alpha1"
	"github.com/TechnoTUT/fortigate-operator/internal/fortigate"
)

const (
	policyPath       = "firewall/policy"
	policyMaxNameLen = 35
)

// PolicyReconciler reconciles FirewallPolicy.
//
// Policies are keyed by a number (policyid) on the FortiGate, so they are looked up by name.
// The whole policy list is read on every reconcile, which also gives the evaluation order.
type PolicyReconciler struct {
	client.Client
	Options
}

// NewPolicyReconciler returns the reconciler for FirewallPolicy.
func NewPolicyReconciler(c client.Client, o Options) *PolicyReconciler {
	return &PolicyReconciler{Client: c, Options: o}
}

// SetupWithManager registers the reconciler. Policies are reconciled one at a time, because
// moving one policy changes the order the others see.
func (r *PolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.FirewallPolicy{}, builder.WithPredicates(specChanged())).
		Watches(&v1alpha1.FirewallAddress{}, handler.EnqueueRequestsFromMapFunc(r.policiesFor), builder.WithPredicates(becameReady())).
		Watches(&v1alpha1.FirewallService{}, handler.EnqueueRequestsFromMapFunc(r.policiesFor), builder.WithPredicates(becameReady())).
		WithOptions(controller.Options{MaxConcurrentReconciles: 1}).
		Named("firewallpolicy").
		Complete(r)
}

// policyFields returns the fields to write, without name.
func policyFields(p *v1alpha1.FirewallPolicy) fortigate.Object {
	s := p.Spec
	def := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	action := def(s.Action, "accept")
	logtraffic := def(s.LogTraffic, "utm")
	if action == "deny" && logtraffic == "utm" {
		// A deny policy has no UTM inspection to log, and FortiOS stores disable instead of utm.
		// utm is the default, so it also stands for "not set".
		logtraffic = "disable"
	}
	return fortigate.Object{
		"srcintf":    nameList(s.SrcIntf),
		"dstintf":    nameList(s.DstIntf),
		"srcaddr":    nameList(s.SrcAddr),
		"dstaddr":    nameList(s.DstAddr),
		"service":    nameList(s.Service),
		"action":     action,
		"schedule":   def(s.Schedule, "always"),
		"nat":        def(s.NAT, "disable"),
		"status":     def(s.Status, "enable"),
		"logtraffic": logtraffic,
		"comments":   withMarker(p, s.Comments),
	}
}

// policyEntry is a policy in the list read from the FortiGate.
type policyEntry struct {
	index int
	id    int
	obj   fortigate.Object
}

func findPolicy(list []fortigate.Object, name string) (policyEntry, bool) {
	for i, o := range list {
		if n, _ := o["name"].(string); n == name {
			id, _ := strconv.Atoi(scalarString(o["policyid"]))
			return policyEntry{index: i, id: id, obj: o}, true
		}
	}
	return policyEntry{}, false
}

// ownedPolicies returns the policies whose marker names obj, in order.
func ownedPolicies(list []fortigate.Object, obj client.Object) []policyEntry {
	self := obj.GetNamespace() + "/" + obj.GetName()
	var out []policyEntry
	for i, o := range list {
		if ownerOf(scalarString(o["comments"])) == self {
			id, _ := strconv.Atoi(scalarString(o["policyid"]))
			out = append(out, policyEntry{index: i, id: id, obj: o})
		}
	}
	return out
}

// Reconcile implements reconcile.Reconciler.
func (r *PolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	p := &v1alpha1.FirewallPolicy{}
	if err := r.Get(ctx, req.NamespacedName, p); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	name := fortiName(p, p.Spec.CommonSpec)
	if !p.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, r.finalize(ctx, p, name)
	}
	if controllerutil.AddFinalizer(p, Finalizer) {
		if err := r.Update(ctx, p); err != nil {
			return ctrl.Result{}, err
		}
	}

	orig := p.DeepCopy()
	res, syncErr := r.sync(ctx, p, name)
	p.Status.Name = name
	p.Status.LastSyncTime = now()
	if syncErr == nil {
		p.Status.ObservedGeneration = p.Generation
	}
	if err := r.Status().Patch(ctx, p, client.MergeFrom(orig)); err != nil {
		return ctrl.Result{}, err
	}
	if syncErr != nil {
		return ctrl.Result{}, syncErr
	}
	if res.RequeueAfter == 0 {
		res.RequeueAfter = r.Resync
	}
	return res, nil
}

func (r *PolicyReconciler) sync(ctx context.Context, p *v1alpha1.FirewallPolicy, name string) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	ready := func(s metav1.ConditionStatus, reason, msg string) {
		setReady(&p.Status.Conditions, p.Generation, s, reason, msg)
	}
	fail := func(err error) (ctrl.Result, error) {
		ready(metav1.ConditionFalse, v1alpha1.ReasonAPIError, err.Error())
		return ctrl.Result{}, err
	}

	// A missing reference is expected while an application is being deployed, and the watches
	// reconcile the policy when it becomes ready. The short requeue covers objects that are not
	// managed here.
	writeFailed := func(err error) (ctrl.Result, error) {
		if !fortigate.IsReferenceMissing(err) {
			return fail(err)
		}
		waiting, listErr := r.notReady(ctx, p)
		if listErr != nil {
			return fail(listErr)
		}
		reason, msg := v1alpha1.ReasonNotFound, "an address, service, interface or schedule the policy refers to does not exist on the FortiGate: "+err.Error()
		if len(waiting) > 0 {
			reason, msg = v1alpha1.ReasonNotReady, "waiting for "+strings.Join(waiting, ", ")
		}
		ready(metav1.ConditionFalse, reason, msg)
		logger.Info("a reference is missing on the FortiGate", "name", name, "reason", reason, "message", msg)
		return ctrl.Result{RequeueAfter: min(time.Minute, r.Resync)}, nil
	}

	if len(name) > policyMaxNameLen {
		ready(metav1.ConditionFalse, v1alpha1.ReasonInvalid, fmt.Sprintf("name %q is longer than %d characters", name, policyMaxNameLen))
		return ctrl.Result{}, nil
	}
	if pos := p.Spec.Position; pos != nil && (pos.Before == name || pos.After == name) {
		ready(metav1.ConditionFalse, v1alpha1.ReasonInvalid, "position refers to the policy itself")
		return ctrl.Result{}, nil
	}
	want := policyFields(p)

	list, err := r.FortiGate.List(ctx, policyPath)
	if err != nil {
		return fail(err)
	}
	cur, found := findPolicy(list, name)
	if !found {
		// Renamed on the FortiGate: take the policy with this resource's marker and rename it back.
		if owned := ownedPolicies(list, p); len(owned) > 0 {
			cur, found = owned[0], true
			want["name"] = name
		}
	}
	var actions []string
	if !found {
		if r.DryRun {
			logger.Info("dry run: would create", "path", policyPath, "name", name, "body", want)
			ready(metav1.ConditionFalse, v1alpha1.ReasonDryRun, "would create the policy")
			return ctrl.Result{}, nil
		}
		body := fortigate.Object{"policyid": 0, "name": name}
		for k, v := range want {
			body[k] = v
		}
		mkey, err := r.FortiGate.Create(ctx, policyPath, body)
		if err != nil {
			return writeFailed(err)
		}
		logger.Info("created", "path", policyPath, "name", name, "policyid", mkey)
		actions = append(actions, "created")
	} else {
		p.Status.PolicyID = cur.id
		if why := ownership(p, scalarString(cur.obj["comments"])); why != "" {
			ready(metav1.ConditionFalse, v1alpha1.ReasonConflict, why)
			return ctrl.Result{}, nil
		}
		if changed := diff(want, cur.obj); len(changed) > 0 {
			if r.DryRun {
				logger.Info("dry run: would update", "path", policyPath, "name", name, "policyid", cur.id, "fields", changed)
				ready(metav1.ConditionFalse, v1alpha1.ReasonDryRun, "would update "+strings.Join(changed, ", "))
				return ctrl.Result{}, nil
			}
			body := fortigate.Object{}
			for _, k := range changed {
				body[k] = want[k]
			}
			if err := r.FortiGate.Update(ctx, policyPath, strconv.Itoa(cur.id), body); err != nil {
				return writeFailed(err)
			}
			logger.Info("updated", "path", policyPath, "name", name, "policyid", cur.id, "fields", changed)
			actions = append(actions, "updated")
		}
	}

	if len(actions) > 0 {
		// Read the list again: the policy ID of a new policy and the stored values come from it.
		if list, err = r.FortiGate.List(ctx, policyPath); err != nil {
			return fail(err)
		}
		if cur, found = findPolicy(list, name); !found {
			return fail(fmt.Errorf("policy %q is missing after it was written", name))
		}
		p.Status.PolicyID = cur.id
	}

	if pos := p.Spec.Position; pos != nil {
		where, refName := "before", pos.Before
		if pos.After != "" {
			where, refName = "after", pos.After
		}
		ref, ok := findPolicy(list, refName)
		if !ok {
			ready(metav1.ConditionFalse, v1alpha1.ReasonNotFound, fmt.Sprintf("position: policy %q does not exist on the FortiGate", refName))
			return ctrl.Result{}, nil
		}
		misplaced := (where == "before" && cur.index > ref.index) || (where == "after" && cur.index < ref.index)
		if misplaced {
			if r.DryRun {
				logger.Info("dry run: would move", "name", name, where, refName)
				ready(metav1.ConditionFalse, v1alpha1.ReasonDryRun, fmt.Sprintf("would move the policy %s %q", where, refName))
				return ctrl.Result{}, nil
			}
			if err := r.FortiGate.Move(ctx, policyPath, strconv.Itoa(cur.id), where, strconv.Itoa(ref.id)); err != nil {
				return fail(err)
			}
			logger.Info("moved", "name", name, "policyid", cur.id, where, refName)
		}
	}

	if d := diff(want, cur.obj); len(d) > 0 {
		ready(metav1.ConditionFalse, v1alpha1.ReasonNotConverged, "the FortiGate stored different values for "+strings.Join(d, ", "))
		return ctrl.Result{}, nil
	}
	// A copy made on the FortiGate carries the marker too. It may have been made on purpose, so it
	// is reported and not deleted until the resource is deleted.
	var extra []string
	for _, o := range ownedPolicies(list, p) {
		if o.id != cur.id {
			extra = append(extra, fmt.Sprintf("%d (%q)", o.id, scalarString(o.obj["name"])))
		}
	}
	if len(extra) > 0 {
		ready(metav1.ConditionFalse, v1alpha1.ReasonConflict,
			"other policies carry the marker of this resource; delete them or remove the marker from their comments: "+strings.Join(extra, ", "))
		return ctrl.Result{}, nil
	}
	ready(metav1.ConditionTrue, v1alpha1.ReasonSynced, "the FortiGate policy matches the spec")
	return ctrl.Result{}, nil
}

// notReady returns the FirewallAddresses and FirewallServices that the policy refers to by their
// FortiGate name and that are not ready.
func (r *PolicyReconciler) notReady(ctx context.Context, p *v1alpha1.FirewallPolicy) ([]string, error) {
	var out []string
	add := func(kind string, o client.Object, name string, refs []string, conds []metav1.Condition) {
		if slices.Contains(refs, name) && !meta.IsStatusConditionTrue(conds, v1alpha1.ConditionReady) {
			out = append(out, fmt.Sprintf("%s %s/%s", kind, o.GetNamespace(), o.GetName()))
		}
	}
	var addrs v1alpha1.FirewallAddressList
	if err := r.Client.List(ctx, &addrs); err != nil {
		return nil, err
	}
	for i := range addrs.Items {
		a := &addrs.Items[i]
		add("FirewallAddress", a, fortiName(a, a.Spec.CommonSpec), slices.Concat(p.Spec.SrcAddr, p.Spec.DstAddr), a.Status.Conditions)
	}
	var svcs v1alpha1.FirewallServiceList
	if err := r.Client.List(ctx, &svcs); err != nil {
		return nil, err
	}
	for i := range svcs.Items {
		s := &svcs.Items[i]
		add("FirewallService", s, fortiName(s, s.Spec.CommonSpec), p.Spec.Service, s.Status.Conditions)
	}
	slices.Sort(out)
	return out, nil
}

// policiesFor maps a FirewallAddress or FirewallService to the policies that refer to it.
// References are FortiGate names, so a policy in another namespace may refer to it too.
func (r *PolicyReconciler) policiesFor(ctx context.Context, obj client.Object) []reconcile.Request {
	var refers func(*v1alpha1.FirewallPolicy) bool
	switch o := obj.(type) {
	case *v1alpha1.FirewallAddress:
		name := fortiName(o, o.Spec.CommonSpec)
		refers = func(p *v1alpha1.FirewallPolicy) bool {
			return slices.Contains(p.Spec.SrcAddr, name) || slices.Contains(p.Spec.DstAddr, name)
		}
	case *v1alpha1.FirewallService:
		name := fortiName(o, o.Spec.CommonSpec)
		refers = func(p *v1alpha1.FirewallPolicy) bool { return slices.Contains(p.Spec.Service, name) }
	default:
		return nil
	}
	var list v1alpha1.FirewallPolicyList
	if err := r.Client.List(ctx, &list); err != nil {
		log.FromContext(ctx).Error(err, "cannot list FirewallPolicies", "object", client.ObjectKeyFromObject(obj))
		return nil
	}
	var out []reconcile.Request
	for i := range list.Items {
		if refers(&list.Items[i]) {
			out = append(out, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
		}
	}
	return out
}

// becameReady lets through a FirewallAddress or FirewallService whose Ready condition turned true.
// At startup every policy is reconciled anyway.
func becameReady() predicate.Predicate {
	isReady := func(o client.Object) bool {
		var conds []metav1.Condition
		switch t := o.(type) {
		case *v1alpha1.FirewallAddress:
			conds = t.Status.Conditions
		case *v1alpha1.FirewallService:
			conds = t.Status.Conditions
		}
		return meta.IsStatusConditionTrue(conds, v1alpha1.ConditionReady)
	}
	return predicate.Funcs{
		CreateFunc:  func(event.CreateEvent) bool { return false },
		DeleteFunc:  func(event.DeleteEvent) bool { return false },
		GenericFunc: func(event.GenericEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			return e.ObjectOld != nil && e.ObjectNew != nil && !isReady(e.ObjectOld) && isReady(e.ObjectNew)
		},
	}
}

func (r *PolicyReconciler) finalize(ctx context.Context, p *v1alpha1.FirewallPolicy, name string) error {
	if !controllerutil.ContainsFinalizer(p, Finalizer) {
		return nil
	}
	logger := log.FromContext(ctx)
	if p.Spec.DeletionPolicy != v1alpha1.DeletionPolicyOrphan {
		list, err := r.FortiGate.List(ctx, policyPath)
		if err != nil {
			return err
		}
		targets := ownedPolicies(list, p)
		// The policy with the name of the resource may have no marker yet (adopt annotation).
		if cur, found := findPolicy(list, name); found && ownerOf(scalarString(cur.obj["comments"])) != p.Namespace+"/"+p.Name {
			if ownership(p, scalarString(cur.obj["comments"])) == "" {
				targets = append(targets, cur)
			} else {
				logger.Info("not deleting a policy that this resource does not own", "name", name, "policyid", cur.id)
			}
		}
		for _, cur := range targets {
			curName := scalarString(cur.obj["name"])
			if r.DryRun {
				logger.Info("dry run: would delete", "name", curName, "policyid", cur.id)
				continue
			}
			if err := r.FortiGate.Delete(ctx, policyPath, strconv.Itoa(cur.id)); err != nil && !fortigate.IsNotFound(err) {
				orig := p.DeepCopy()
				setReady(&p.Status.Conditions, p.Generation, metav1.ConditionFalse, v1alpha1.ReasonDeleteFail, err.Error())
				_ = r.Status().Patch(ctx, p, client.MergeFrom(orig))
				return err
			}
			logger.Info("deleted", "name", curName, "policyid", cur.id)
		}
	}
	controllerutil.RemoveFinalizer(p, Finalizer)
	return r.Update(ctx, p)
}
