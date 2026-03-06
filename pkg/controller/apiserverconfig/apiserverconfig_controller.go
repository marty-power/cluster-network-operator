package apiserverconfig

import (
	"context"
	"fmt"
	"log"

	configv1 "github.com/openshift/api/config/v1"
	configinformers "github.com/openshift/client-go/config/informers/externalversions"
	configlisters "github.com/openshift/client-go/config/listers/config/v1"
	"github.com/openshift/cluster-network-operator/pkg/apply"
	cnoclient "github.com/openshift/cluster-network-operator/pkg/client"
	"github.com/openshift/cluster-network-operator/pkg/controller/statusmanager"
	"github.com/openshift/cluster-network-operator/pkg/names"
	"github.com/openshift/library-go/pkg/crypto"
	"github.com/openshift/library-go/pkg/operator/configobserver"
	apiserverobs "github.com/openshift/library-go/pkg/operator/configobserver/apiserver"
	"github.com/openshift/library-go/pkg/operator/configobserver/featuregates"
	"github.com/openshift/library-go/pkg/operator/events"
	"github.com/openshift/library-go/pkg/operator/resourcesynccontroller"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/tools/cache"
	crclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
)

const (
	ConfigMapName      = "apiserver-tls-config"
	ConfigMapNamespace = names.APPLIED_NAMESPACE
	ControllerName     = "apiserverconfig"
)

// APIServerLister implements the library-go APIServerLister interface
type APIServerLister interface {
	APIServerLister() configlisters.APIServerLister
}

// apiServerLister wraps config informers to implement APIServerLister
type apiServerLister struct {
	apiServerLister configlisters.APIServerLister
	configInformers configinformers.SharedInformerFactory
}

func (l *apiServerLister) APIServerLister() configlisters.APIServerLister {
	return l.apiServerLister
}

func (l *apiServerLister) PreRunHasSynced() []cache.InformerSynced {
	return []cache.InformerSynced{
		l.configInformers.Config().V1().APIServers().Informer().HasSynced,
	}
}

func (l *apiServerLister) ResourceSyncer() resourcesynccontroller.ResourceSyncer {
	return nil
}

// Add creates a new APIServerConfig Controller and adds it to the Manager
func Add(mgr manager.Manager, status *statusmanager.StatusManager, c cnoclient.Client, featureGates featuregates.FeatureGate, configInformers configinformers.SharedInformerFactory, recorder events.Recorder) error {
	return add(mgr, newReconciler(mgr, status, c, featureGates, configInformers, recorder))
}

// newReconciler returns a new reconcile.Reconciler
func newReconciler(mgr manager.Manager, status *statusmanager.StatusManager, c cnoclient.Client, featureGates featuregates.FeatureGate, configInformers configinformers.SharedInformerFactory, recorder events.Recorder) reconcile.Reconciler {
	listers := &apiServerLister{
		apiServerLister: configInformers.Config().V1().APIServers().Lister(),
		configInformers: configInformers,
	}
	return &ReconcileAPIServerConfig{
		client:       c,
		scheme:       mgr.GetScheme(),
		status:       status,
		featureGates: featureGates,
		listers:      listers,
		recorder:     recorder,
	}
}

// add adds a new Controller to mgr with r as the reconcile.Reconciler
func add(mgr manager.Manager, r reconcile.Reconciler) error {
	// Create a new controller
	c, err := controller.New("apiserverconfig-controller", mgr, controller.Options{Reconciler: r})
	if err != nil {
		return err
	}

	// Watch for changes to APIServer resource
	err = c.Watch(source.Kind[crclient.Object](mgr.GetCache(), &configv1.APIServer{}, &handler.EnqueueRequestForObject{}, predicate.GenerationChangedPredicate{}))
	if err != nil {
		return err
	}

	return nil
}

var _ reconcile.Reconciler = &ReconcileAPIServerConfig{}

// ReconcileAPIServerConfig reconciles APIServer object and extracts TLS security profile
type ReconcileAPIServerConfig struct {
	client       cnoclient.Client
	scheme       *runtime.Scheme
	status       *statusmanager.StatusManager
	featureGates featuregates.FeatureGate
	listers      configobserver.Listers
	recorder     events.Recorder
}

// Reconcile observes the APIServer TLS security profile and stores it in a ConfigMap
func (r *ReconcileAPIServerConfig) Reconcile(ctx context.Context, request reconcile.Request) (reconcile.Result, error) {
	defer utilruntime.HandleCrash(r.status.SetDegradedOnPanicAndCrash)
	log.Printf("Reconciling APIServer.config.openshift.io %s\n", request.Name)

	// We only care about the "cluster" APIServer
	if request.Name != "cluster" {
		log.Printf("Ignoring APIServer without name 'cluster'")
		return reconcile.Result{}, nil
	}

	// Use library-go ObserveTLSSecurityProfileWithPaths to extract TLS configuration
	// Use custom paths for our ConfigMap storage (not the standard servingInfo paths)
	existingConfig := map[string]interface{}{}
	observedConfig, errs := apiserverobs.ObserveTLSSecurityProfileWithPaths(
		r.listers,
		r.recorder,
		existingConfig,
		[]string{"minTLSVersion"},    // path for minTLSVersion in our ConfigMap
		[]string{"cipherSuites"},      // path for cipherSuites in our ConfigMap
	)

	if len(errs) > 0 {
		log.Printf("Errors observing TLS security profile: %v", errs)
		r.status.MaybeSetDegraded(statusmanager.OperatorConfig, "ObserveTLSSecurityProfile",
			fmt.Sprintf("Error observing TLS security profile: %v", errs))
		// Continue with observed config even if there are errors
	}

	return r.createOrUpdateConfigMap(ctx, observedConfig)
}

// createOrUpdateConfigMap creates or updates the ConfigMap with TLS settings from observed config
func (r *ReconcileAPIServerConfig) createOrUpdateConfigMap(ctx context.Context, observedConfig map[string]interface{}) (reconcile.Result, error) {
	// Extract TLS settings from observed config
	minTLSVersion, _, err := unstructured.NestedString(observedConfig, "minTLSVersion")
	if err != nil {
		log.Printf("Error extracting minTLSVersion from observed config: %v", err)
		r.status.MaybeSetDegraded(statusmanager.OperatorConfig, "ExtractTLSConfig",
			fmt.Sprintf("Error extracting minTLSVersion: %v", err))
		return reconcile.Result{}, err
	}

	cipherSuites, _, err := unstructured.NestedStringSlice(observedConfig, "cipherSuites")
	if err != nil {
		log.Printf("Error extracting cipherSuites from observed config: %v", err)
		r.status.MaybeSetDegraded(statusmanager.OperatorConfig, "ExtractTLSConfig",
			fmt.Sprintf("Error extracting cipherSuites: %v", err))
		return reconcile.Result{}, err
	}

	log.Printf("APIServer TLS config: minTLSVersion=%s, cipherSuites=%v", minTLSVersion, cipherSuites)

	// Create ConfigMap with TLS settings
	cm := &corev1.ConfigMap{
		TypeMeta: metav1.TypeMeta{
			APIVersion: "v1",
			Kind:       "ConfigMap",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      ConfigMapName,
			Namespace: ConfigMapNamespace,
		},
		Data: map[string]string{
			"minTLSVersion": minTLSVersion,
			"cipherSuites":  formatCipherSuites(cipherSuites),
		},
	}

	// Apply the ConfigMap
	if err := apply.ApplyObject(ctx, r.client, cm, ControllerName); err != nil {
		log.Printf("Could not apply TLS config ConfigMap: %v", err)
		r.status.MaybeSetDegraded(statusmanager.OperatorConfig, "ApplyTLSConfig",
			fmt.Sprintf("Error while updating TLS config ConfigMap: %v", err))
		return reconcile.Result{}, err
	}

	log.Println("Successfully updated APIServer TLS config ConfigMap")
	r.status.SetNotDegraded(statusmanager.OperatorConfig)
	return reconcile.Result{}, nil
}

// getSecurityProfileCiphers returns default TLS settings using library-go crypto
func getSecurityProfileCiphers(profile *configv1.TLSSecurityProfile) (string, []string) {
	var profileType configv1.TLSProfileType
	if profile == nil {
		profileType = crypto.DefaultTLSProfileType
	} else {
		profileType = profile.Type
	}

	var profileSpec *configv1.TLSProfileSpec
	if profileType == configv1.TLSProfileCustomType {
		if profile != nil && profile.Custom != nil {
			profileSpec = &profile.Custom.TLSProfileSpec
		}
	} else {
		profileSpec = configv1.TLSProfiles[profileType]
	}

	// nothing found / custom type set but no actual custom spec
	if profileSpec == nil {
		profileSpec = configv1.TLSProfiles[crypto.DefaultTLSProfileType]
	}

	// need to remap all Ciphers to their respective IANA names used by Go
	return string(profileSpec.MinTLSVersion), crypto.OpenSSLToIANACipherSuites(profileSpec.Ciphers)
}

// formatCipherSuites formats cipher suites as a comma-separated string
func formatCipherSuites(cipherSuites []string) string {
	result := ""
	for i, suite := range cipherSuites {
		if i > 0 {
			result += ","
		}
		result += suite
	}
	return result
}

// ParseCipherSuites parses a comma-separated string of cipher suites
func ParseCipherSuites(cipherSuitesStr string) []string {
	if cipherSuitesStr == "" {
		return []string{}
	}

	suites := []string{}
	for _, suite := range splitCipherSuites(cipherSuitesStr) {
		trimmed := trimSpace(suite)
		if trimmed != "" {
			suites = append(suites, trimmed)
		}
	}
	return suites
}

// splitCipherSuites splits a string by comma
func splitCipherSuites(s string) []string {
	if s == "" {
		return []string{}
	}

	var result []string
	current := ""
	for i := 0; i < len(s); i++ {
		if s[i] == ',' {
			result = append(result, current)
			current = ""
		} else {
			current += string(s[i])
		}
	}
	if current != "" || len(result) > 0 {
		result = append(result, current)
	}
	return result
}

// trimSpace removes leading and trailing spaces
func trimSpace(s string) string {
	start := 0
	end := len(s)

	for start < end && (s[start] == ' ' || s[start] == '\t' || s[start] == '\n' || s[start] == '\r') {
		start++
	}

	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\n' || s[end-1] == '\r') {
		end--
	}

	return s[start:end]
}

// GetTLSConfig retrieves the TLS configuration from the ConfigMap
func GetTLSConfig(ctx context.Context, client cnoclient.Client) (minTLSVersion string, cipherSuites []string, err error) {
	cm := &corev1.ConfigMap{}
	err = client.Default().CRClient().Get(ctx, crclient.ObjectKey{
		Name:      ConfigMapName,
		Namespace: ConfigMapNamespace,
	}, cm)

	if err != nil {
		if apierrors.IsNotFound(err) {
			// Return defaults if ConfigMap doesn't exist
			minTLSVersion, cipherSuites = getSecurityProfileCiphers(nil)
			return minTLSVersion, cipherSuites, nil
		}
		return "", nil, err
	}

	minTLSVersion = cm.Data["minTLSVersion"]
	if minTLSVersion == "" {
		// Use default if not set
		minTLSVersion, _ = getSecurityProfileCiphers(nil)
	}

	cipherSuitesStr := cm.Data["cipherSuites"]
	if cipherSuitesStr != "" {
		cipherSuites = ParseCipherSuites(cipherSuitesStr)
	} else {
		// Use default if not set
		_, cipherSuites = getSecurityProfileCiphers(nil)
	}

	return minTLSVersion, cipherSuites, nil
}
