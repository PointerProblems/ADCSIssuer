package adcs

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"context"
	"time"
	"github.com/Azure/go-ntlmssp"
	"github.com/golang/glog"
	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"io/ioutil"
	"net/http"
	neturl "net/url"
	"regexp"
	"strings"
	"sigs.k8s.io/controller-runtime/pkg/client"
	cmmeta "github.com/jetstack/cert-manager/pkg/apis/meta/v1"
	cmapi "github.com/jetstack/cert-manager/pkg/apis/certmanager/v1"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	//cmapi "github.com/jetstack/cert-manager/pkg/apis/certmanager/v1alpha2"
	//cmmeta "github.com/jetstack/cert-manager/pkg/apis/meta/v1"
	//metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type AdcsResponseStatus int

const (
	Unknown  AdcsResponseStatus = 0
	Pending  AdcsResponseStatus = 1
	Ready    AdcsResponseStatus = 2
	Errored  AdcsResponseStatus = 3
	Rejected AdcsResponseStatus = 4
)

type AdcsCertsrv interface {
	// Request new certificate.
	// Returns (cert status, certificate or description, id, error)
	// If cert status is 'Unknown' the state of the certificate info couldn't be obtained from  certsrv. Check for error.
	// If cert status is 'Ready' the cert is returned immediately in 'certificate'.
	// If cert status is 'Pending' the cert can be obtained later with getExistingCertificate using the 'id' (see 'description' for more details)
	// If cert status is 'Error' see 'description' for details.
	RequestCertificate(csr string, template string) (AdcsResponseStatus, string, string, error)

	// Get previously requested certicate from Certserv
	// Returns (cert status, certificate or description, id, error)
	// If cert status is 'Unknown' the state of the certificate info couldn't be obtained from certsrv. Check for error.
	// If cert status is 'Ready' the cert is returned in 'certificate'.
	// If cert status is 'Pending' the cert can be obtained later with getExistingCertificate using the 'id' (see 'description' for more details)
	// If cert status is 'Error' see 'description' for details.
	GetExistingCertificate(id string) (AdcsResponseStatus, string, string, error)

	// Get the certsrv' CA cert
	// Returns ( certificate, error)
	GetCaCertificate() (string, error)

	// Get the certsrv' CA chain
	// Returns (certificate, error)
	GetCaCertificateChain() (string, error)
}


type NtlmCertsrv struct {
	url        string
	username   string
	password   string
	ca         string
	httpClient *http.Client
}

const (
	certnew_cer = "certnew.cer"
	certnew_p7b = "certnew.p7b"
	certcarc    = "certcarc.asp"
	certfnsh    = "certfnsh.asp"

	ct_pkix   = "application/pkix-cert"
	ct_pkcs7  = "application/x-pkcs7-certificates"
	ct_html   = "text/html"
	ct_urlenc = "application/x-www-form-urlencoded"
)

func NewNtlmCertsrv(url string, username string, password string, caCertPool *x509.CertPool, verify bool) (AdcsCertsrv, error) {
	var client *http.Client
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: false,
			RootCAs:            caCertPool,
		},
	}

	if username != "" && password != "" {
		// Set up NTLM authentication
		client = &http.Client{
			Transport: ntlmssp.Negotiator{
				RoundTripper: transport,
			},
		}
	} else {
		// Plain client with no NTLM
		client = &http.Client{
			Transport: transport,
		}
		glog.Warning("Not using NTLM")
	}

	c := &NtlmCertsrv{
		url:        url,
		username:   username,
		password:   password,
		httpClient: client,
	}
	if verify {
		success, err := c.verifyNtlm()
		if !success {
			return nil, err
		}
	}
	return c, nil
}

// Check if NTLM authentication is working for current credentials and URL
func (s *NtlmCertsrv) verifyNtlm() (bool, error) {
	glog.Infof("NTLM verification for user %s in URL %s", s.username, s.url)
	req, _ := http.NewRequest("GET", s.url, nil)
	req.SetBasicAuth(s.username, s.password)
	res, err := s.httpClient.Do(req)
	if err != nil {
		glog.Errorf("ADCS server error: %s", err.Error())
		return false, err
	}
	glog.Infof("NTLM verification successful (res = %s)", res.Status)
	return true, nil
}

/*
 * Returns:
 * - Certificate response status
 * - Certificate (if status is Ready) or status description (if status is not Ready)
 * - ADCS Request ID
 * - Error
 */
func (s *NtlmCertsrv) GetExistingCertificate(id string) (AdcsResponseStatus, string, string, error) {
	var certStatus AdcsResponseStatus = Unknown

	url := fmt.Sprintf("%s/%s?ReqID=%s&ENC=b64", s.url, certnew_cer, id)
	req, _ := http.NewRequest("GET", url, nil)
	req.SetBasicAuth(s.username, s.password)
	req.Header.Set("User-agent", "Mozilla")
	res, err := s.httpClient.Do(req)
	if err != nil {
		glog.Errorf("ADCS Certserv error: %s", err.Error())
		return certStatus, "", id, err
	}
	defer res.Body.Close()

	if res.StatusCode == http.StatusOK {
		switch ct := strings.Split(res.Header.Get(http.CanonicalHeaderKey("content-type")), ";"); ct[0] {
		case ct_html:
			// Denied or pending
			body, err := ioutil.ReadAll(res.Body)
			if err != nil {
				glog.Errorf("Cannot read ADCS Certserv response: %s", err.Error())
				return certStatus, "", id, err
			}
			bodyString := string(body)
			dispositionMessage := "unknown"
			exp := regexp.MustCompile(`Disposition message:[^\t]+\t\t([^\r\n]+)`)
			found := exp.FindStringSubmatch(bodyString)
			if len(found) > 1 {
				dispositionMessage = found[1]
				expPending := regexp.MustCompile(`.*Taken Under Submission*.`)
				expRejected := regexp.MustCompile(`.*Denied by*.`)
				switch true {
				case expPending.MatchString(bodyString):
					certStatus = Pending
				case expRejected.MatchString(bodyString):
					certStatus = Rejected
				default:
					certStatus = Errored
				}

			} else {
				// If the response page is not formatted as we expect it
				// we just log the entire page
				disp := bodyString
				if len(found) == 1 {
					// Or at least the 'Disposition message' section
					disp = found[0]
				}
				err = fmt.Errorf("Disposition message unknown: %s", disp)
				glog.Errorf(err.Error())
			}

			lastStatusMessage := ""
			exp = regexp.MustCompile(`LastStatus:[^\t]+\t\t([^\r\n]+)`)
			found = exp.FindStringSubmatch(bodyString)
			if len(found) > 1 {
				lastStatusMessage = " " + found[1]
			} else {
				glog.Warningf("Last status unknown.")
			}
			return certStatus, dispositionMessage + lastStatusMessage, id, err

		case ct_pkix:
			// Certificate
			cert, err := ioutil.ReadAll(res.Body)
			if err != nil {
				glog.Errorf("Cannot read ADCS Certserv response: %s", err.Error())
				return certStatus, "", id, err
			}
			return Ready, string(cert), id, nil
		default:
			err = fmt.Errorf("Unexpected content type %s:", ct)
			glog.Errorf(err.Error())
			return certStatus, "", id, err
		}
	}
	return certStatus, "", id, fmt.Errorf("ADCS Certsrv response status %s. Error: %s", res.Status, err.Error())

}

/*
 * Returns:
 * - Certificate response status
 * - Certificate (if status is Ready) or status description (if status is not Ready)
 * - ADCS Request ID (if known)
 * - Error
 */
func (s *NtlmCertsrv) RequestCertificate(csr string, template string) (AdcsResponseStatus, string, string, error) {
	var certStatus AdcsResponseStatus = Unknown

	url := fmt.Sprintf("%s/%s", s.url, certfnsh)
	params := neturl.Values{
		"Mode":                {"newreq"},
		"CertRequest":         {csr},
		"CertAttrib":          {"CertificateTemplate:" + template},
		"FriendlyType":        {"Saved-Request Certificate"},
		"TargetStoreFlags":    {"0"},
		"SaveCert":            {"yes"},
		"CertificateTemplate": {template},
	}
	req, err := http.NewRequest("POST", url, bytes.NewBufferString(params.Encode()))
	if err != nil {
		glog.Errorf("Cannot create request: %s", err.Error())
		return certStatus, "", "", err
	}
	req.SetBasicAuth(s.username, s.password)
	req.Header.Set("User-agent", "Mozilla")
	req.Header.Set("Content-type", ct_urlenc)

	glog.V(1).Infof("Sending request:\n %v\n", req)

	res, err := s.httpClient.Do(req)
	if err != nil {
		glog.Errorf("ADCS Certserv error: %s", err.Error())
		return certStatus, "", "", err
	}
	body, err := ioutil.ReadAll(res.Body)
	if res.Header.Get("Content-type") == ct_pkix {
		return Ready, string(body), "none", nil
	}

	if err != nil {
		glog.Errorf("Cannot read ADCS Certserv response: %s", err.Error())
		return certStatus, "", "", err
	}

	bodyString := string(body)

	glog.V(1).Infof("Body:\n%s", bodyString)

	exp := regexp.MustCompile(`certnew.cer\?ReqID=([0-9]+)&`)
	found := exp.FindStringSubmatch(bodyString)
	certId := ""
	if len(found) > 1 {
		certId = found[1]
	} else {
		exp = regexp.MustCompile(`Your Request Id is ([0-9]+).`)
		found = exp.FindStringSubmatch(bodyString)
		if len(found) > 1 {
			certId = found[1]
		} else {
			errorString := ""
			exp = regexp.MustCompile(`The disposition message is "([^"]+)`)
			found = exp.FindStringSubmatch(bodyString)
			if len(found) > 1 {
				errorString = found[1]
			} else {
				errorString = "Unknown error occured"
				glog.Errorf(bodyString)
			}
			glog.Errorf("Couldn't obtain new certificate ID")
			return certStatus, "", "", fmt.Errorf(errorString)
		}
	}

	return s.GetExistingCertificate(certId)
}

func (s *NtlmCertsrv) obtainCaCertificate(certPage string, expectedContentType string) (string, error) {

	// Check for newest renewal number
	url := fmt.Sprintf("%s/%s", s.url, certcarc)
	req, _ := http.NewRequest("GET", url, nil)
	req.SetBasicAuth(s.username, s.password)
	req.Header.Set("User-agent", "Mozilla")
	res1, err := s.httpClient.Do(req)
	if err != nil {
		glog.Errorf("ADCS Certserv error: %s", err.Error())
		return "", err
	}
	defer res1.Body.Close()
	body, err := ioutil.ReadAll(res1.Body)
	if err != nil {
		glog.Errorf("Cannot read ADCS Certserv response: %s", err.Error())
		return "", err
	}

	renewal := "0"
	exp := regexp.MustCompile(`var nRenewals=([0-9]+);`)
	found := exp.FindStringSubmatch(string(body))
	if len(found) > 1 {
		renewal = found[1]
	} else {
		glog.Warningf("Renewal not found. Using '0'.")
	}

	// Get CA cert (newest renewal number)
	url = fmt.Sprintf("%s/%s?ReqID=CACert&ENC=b64&Renewal=%s", s.url, certPage, renewal)
	req, _ = http.NewRequest("GET", url, nil)
	req.SetBasicAuth(s.username, s.password)
	req.Header.Set("User-agent", "Mozilla")
	res2, err := s.httpClient.Do(req)
	if err != nil {
		glog.Errorf("ADCS Certserv error: %s", err.Error())
		return "", err
	}
	defer res2.Body.Close()

	if res2.StatusCode == http.StatusOK {
		ct := res2.Header.Get(http.CanonicalHeaderKey("content-type"))
		if expectedContentType != ct {
			err = fmt.Errorf("Unexpected content type %s:", ct)
			glog.Errorf(err.Error())
			return "", err
		}
		body, err := ioutil.ReadAll(res2.Body)
		if err != nil {
			glog.Errorf("Cannot read ADCS Certserv response: %s", err.Error())
			return "", err
		}
		return string(body), nil
	}
	return "", fmt.Errorf("ADCS Certsrv response status %s. Error: %s", res2.Status, err.Error())
}
func (s *NtlmCertsrv) GetCaCertificate() (string, error) {
	glog.Infof("Getting CA from ADCS Certsrv %s", s.url)
	return s.obtainCaCertificate(certnew_cer, ct_pkix)
}
func (s *NtlmCertsrv) GetCaCertificateChain() (string, error) {
	glog.Infof("Getting CA Chain from ADCS Certsrv %s", s.url)
	return s.obtainCaCertificate(certnew_p7b, ct_pkcs7)
}



const (
	adcsCertTemplate = "BasicSSLWebServer"
)

type Issuer struct {
	client.Client
	certServ            adcs.AdcsCertsrv
	RetryInterval       time.Duration
	StatusCheckInterval time.Duration
}

// Go to ADCS for a certificate. If current status is 'Pending' then
// check for existing request. Otherwise ask for new.
// The current status is set in the passed request.
// If status is 'Ready' the returns include certificate and CA cert respectively.
func (i *Issuer) Issue(ctx context.Context, ar *api.AdcsRequest) ([]byte, []byte, error) {
	var adcsResponseStatus adcs.AdcsResponseStatus
	var desc string
	var id string
	var err error
	if ar.Status.State != api.Unknown {
		// Of all the statuses only Pending requires processing.
		// All others are final
		if ar.Status.State == api.Pending {
			// Check the status of the reqeust on the ADCS
			if ar.Status.Id == "" {
				return nil, nil, fmt.Errorf("ADCS ID not set.")
			}
			adcsResponseStatus, desc, id, err = i.certServ.GetExistingCertificate(ar.Status.Id)
		} else {
			// Nothing to do
			return nil, nil, nil
		}
	} else {
		// New request
		adcsResponseStatus, desc, id, err = i.certServ.RequestCertificate(string(ar.Spec.CSRPEM), adcsCertTemplate)
	}
	if err != nil {
		// This is a local error
		return nil, nil, err
	}

	var cert []byte
	switch adcsResponseStatus {
	case adcs.Pending:
		// It must be checked again later
		ar.Status.State = api.Pending
		ar.Status.Id = id
		ar.Status.Reason = desc
	case adcs.Ready:
		// Certificate obtained successfully
		ar.Status.State = api.Ready
		ar.Status.Id = id
		ar.Status.Reason = ""
		cert = []byte(desc)
	case adcs.Rejected:
		// Certificate request rejected by ADCS
		ar.Status.State = api.Rejected
		ar.Status.Id = id
		ar.Status.Reason = desc
	case adcs.Errored:
		// Unknown problem occured on ADCS
		ar.Status.State = api.Errored
		ar.Status.Id = id
		ar.Status.Reason = desc
	}

	ca, err := i.certServ.GetCaCertificateChain()
	if err != nil {
		return nil, nil, err
	}

	return cert, []byte(ca), nil

}

const (
	defaultStatusCheckInterval = "6h"
	defaultRetryInterval       = "1h"
)

type IssuerFactory struct {
	client.Client
	Log                      logr.Logger
	ClusterResourceNamespace string
}

func (f *IssuerFactory) GetIssuer(ctx context.Context, ref cmmeta.ObjectReference, namespace string) (*Issuer, error) {
	key := client.ObjectKey{Namespace: namespace, Name: ref.Name}

	switch strings.ToLower(ref.Kind) {
	case "adcsissuer":
		return f.getAdcsIssuer(ctx, key)
	case "clusteradcsissuer":
		return f.getClusterAdcsIssuer(ctx, key)
	}
	return nil, fmt.Errorf("Unsupported issuer kind %s.", ref.Kind)
}

// Get AdcsIssuer object from K8s and create Issuer
func (f *IssuerFactory) getAdcsIssuer(ctx context.Context, key client.ObjectKey) (*Issuer, error) {
	log := f.Log.WithValues("AdcsIssuer", key)

	issuer := new(api.AdcsIssuer)
	if err := f.Client.Get(ctx, key, issuer); err != nil {
		return nil, err
	}
	// TODO: add checking issuer status

	username, password, err := f.getUserPassword(ctx, issuer.Spec.CredentialsRef.Name, issuer.Namespace)
	if err != nil {
		return nil, err
	}

	certs := issuer.Spec.CABundle
	if len(certs) == 0 {
		return nil, fmt.Errorf("CA Bundle required")
	}

	caCertPool := x509.NewCertPool()
	ok := caCertPool.AppendCertsFromPEM(certs)
	if ok == false {
		return nil, fmt.Errorf("error loading ADCS CA bundle")
	}

	certServ, err := adcs.NewNtlmCertsrv(issuer.Spec.URL, username, password, caCertPool, false)
	if err != nil {
		return nil, err
	}

	statusCheckInterval := getInterval(
		issuer.Spec.StatusCheckInterval,
		defaultStatusCheckInterval,
		log.WithValues("interval", "statusCheckInterval"))
	retryInterval := getInterval(
		issuer.Spec.RetryInterval,
		defaultRetryInterval,
		log.WithValues("interval", "retryInterval"))
	return &Issuer{
		f.Client,
		certServ,
		retryInterval,
		statusCheckInterval,
	}, nil
}

// Get ClusterAdcsIssuer object from K8s and create Issuer
func (f *IssuerFactory) getClusterAdcsIssuer(ctx context.Context, key client.ObjectKey) (*Issuer, error) {
	log := f.Log.WithValues("ClusterAdcsIssuer", key)
	key.Namespace = ""

	issuer := new(api.ClusterAdcsIssuer)
	if err := f.Client.Get(ctx, key, issuer); err != nil {
		return nil, err
	}
	// TODO: add checking issuer status

	username, password, err := f.getUserPassword(ctx, issuer.Spec.CredentialsRef.Name, f.ClusterResourceNamespace)
	if err != nil {
		return nil, err
	}

	certs := issuer.Spec.CABundle
	if len(certs) == 0 {
		return nil, fmt.Errorf("CA Bundle required")
	}

	caCertPool := x509.NewCertPool()
	ok := caCertPool.AppendCertsFromPEM(certs)
	if ok == false {
		return nil, fmt.Errorf("error loading ADCS CA bundle")
	}

	certServ, err := adcs.NewNtlmCertsrv(issuer.Spec.URL, username, password, caCertPool, false)
	if err != nil {
		return nil, err
	}

	statusCheckInterval := getInterval(
		issuer.Spec.StatusCheckInterval,
		defaultStatusCheckInterval,
		log.WithValues("interval", "statusCheckInterval"))
	retryInterval := getInterval(
		issuer.Spec.RetryInterval,
		defaultRetryInterval,
		log.WithValues("interval", "retryInterval"))
	return &Issuer{
		f.Client,
		certServ,
		retryInterval,
		statusCheckInterval,
	}, nil
}

func getInterval(specValue string, def string, log logr.Logger) time.Duration {
	interval, _ := time.ParseDuration(def)
	if specValue != "" {
		i, err := time.ParseDuration(specValue)
		if err != nil {
			log.Error(err, "Cannot parse interval. Using default.")
		} else {
			interval = i
		}
	} else {
		log.Info("Using default")
	}
	return interval
}

// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch

func (f *IssuerFactory) getUserPassword(ctx context.Context, secretName string, namespace string) (string, string, error) {
	secret := new(corev1.Secret)
	if err := f.Client.Get(ctx, client.ObjectKey{Namespace: namespace, Name: secretName}, secret); err != nil {
		return "", "", err
	}
	if _, ok := secret.Data["username"]; !ok {
		return "", "", fmt.Errorf("User name not set in secret")
	}
	if _, ok := secret.Data["password"]; !ok {
		return "", "", fmt.Errorf("Password not set in secret")
	}
	return string(secret.Data["username"]), string(secret.Data["password"]), nil
}
/*

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/


// AdcsRequestReconciler reconciles a AdcsRequest object
type AdcsRequestReconciler struct {
	client.Client
	Log                          logr.Logger
	IssuerFactory                issuers.IssuerFactory
	Recorder                     record.EventRecorder
	CertificateRequestController *CertificateRequestReconciler
}

// +kubebuilder:rbac:groups=adcs.certmanager.csf.nokia.com,resources=adcsrequests,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=adcs.certmanager.csf.nokia.com,resources=adcsrequests/status,verbs=get;update;patch

func (r *AdcsRequestReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := r.Log.WithValues("adcsrequest", req.NamespacedName)

	// your logic here
	log.Info("Processing request")

	// Fetch the AdcsRequest resource being reconciled
	ar := new(api.AdcsRequest)
	if err := r.Client.Get(ctx, req.NamespacedName, ar); err != nil {
		// We don't log error here as this is probably the 'NotFound'
		// case for deleted object.
		//
		// The Manager will log other errors.
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	// Find the issuer
	issuer, err := r.IssuerFactory.GetIssuer(ctx, ar.Spec.IssuerRef, ar.Namespace)
	if err != nil {
		log.WithValues("issuer", ar.Spec.IssuerRef).Error(err, "Couldn't get issuer")
		return ctrl.Result{}, err
	}

	cert, caCert, err := issuer.Issue(ctx, ar)
	if err != nil {
		// This is a local error.
		// We don't change the request status and just put it back on the queue
		// to re-try later.
		log.Error(err, fmt.Sprintf("Failed request will be re-tried in %v", issuer.RetryInterval))
		return ctrl.Result{Requeue: true, RequeueAfter: issuer.RetryInterval}, nil
	}

	// Get the original CertificateRequest to set result in
	cr, err := r.CertificateRequestController.GetCertificateRequest(ctx, req.NamespacedName)
	switch ar.Status.State {
	case api.Pending:
		// Check again later
		log.Info(fmt.Sprintf("Pending request will be re-tried in %v", issuer.StatusCheckInterval))
		r.setStatus(ctx, ar)
		return ctrl.Result{Requeue: true, RequeueAfter: issuer.StatusCheckInterval}, nil
	case api.Ready:
		cr.Status.Certificate = cert
		cr.Status.CA = caCert
		r.CertificateRequestController.SetStatus(ctx, &cr, cmmeta.ConditionTrue, cmapi.CertificateRequestReasonIssued, "ADCS request successfull")
	case api.Rejected:
		// This is a little hack for strange cert-manager behavior in case of failed request. Cert-manager automatically
		// re-tries such requests (re-created CertificateRequest object) what doesn't make sense in case of rejection.
		// We keep the Reason 'Pending' to prevent from re-trying while the actual status is in the Status Condition's Message field.
		// TODO: change it when cert-manager handles this better.
		r.CertificateRequestController.SetStatus(ctx, &cr, cmmeta.ConditionFalse, cmapi.CertificateRequestReasonPending, "ADCS request rejected")
	case api.Errored:
		r.CertificateRequestController.SetStatus(ctx, &cr, cmmeta.ConditionFalse, cmapi.CertificateRequestReasonFailed, "ADCS request errored")
	}
	r.setStatus(ctx, ar)

	return ctrl.Result{}, nil
}

func (r *AdcsRequestReconciler) setStatus(ctx context.Context, ar *api.AdcsRequest) error {

	// Fire an Event to additionally inform users of the change
	eventType := core.EventTypeNormal
	if ar.Status.State == api.Errored || ar.Status.State == api.Rejected {
		eventType = core.EventTypeWarning
	}
	r.Recorder.Event(ar, eventType, string(ar.Status.State), ar.Status.Reason)

	return r.Client.Status().Update(ctx, ar)
}

func (r *AdcsRequestReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&api.AdcsRequest{}).
		Complete(r)
}
// AdcsRequestReconciler reconciles a AdcsRequest object
type CertificateRequestReconciler struct {
	client.Client
	Log      logr.Logger
	Recorder record.EventRecorder

	Clock                  clock.Clock
	CheckApprovedCondition bool
}

var (
	certificateRequestGvk = cmapi.SchemeGroupVersion.WithKind("CertificateRequest")
)

// +kubebuilder:rbac:groups=cert-manager.io,resources=certificaterequests,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=cert-manager.io,resources=certificaterequests/status;certificates/finalizers;certificaterequests/finalizers,verbs=get;update;patch
// +kubebuilder:rbac:groups="",resources=events,verbs=patch;create

func (r *CertificateRequestReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := r.Log.WithValues("certificaterequest", req.NamespacedName)

	// your logic here

	// Fetch the CertificateRequest resource being reconciled
	cr, err := r.GetCertificateRequest(ctx, req.NamespacedName)
	if err != nil {
		// We don't log error here as this is probably the 'NotFound'
		// case for deleted object. The AdcsRequest will be automatically deleted for cascading delete.
		//
		// The Manager will log other errors.
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	// Check the CertificateRequest's issuerRef and if it does not match the api
	// group name, log a message at a debug level and stop processing.
	if cr.Spec.IssuerRef.Group != api.GroupVersion.Group {
		log.V(4).Info("resource does not specify an issuerRef group name that we are responsible for", "group", cr.Spec.IssuerRef.Group)
		return ctrl.Result{}, nil
	}

	// Ignore CertificateRequest if it is already Ready
	if cmapiutil.CertificateRequestHasCondition(&cr, cmapi.CertificateRequestCondition{
		Type:   cmapi.CertificateRequestConditionReady,
		Status: cmmeta.ConditionTrue,
	}) {
		log.V(4).Info("CertificateRequest is Ready. Ignoring.")
		return ctrl.Result{}, nil
	}
	// Ignore CertificateRequest if it is already Failed
	if cmapiutil.CertificateRequestHasCondition(&cr, cmapi.CertificateRequestCondition{
		Type:   cmapi.CertificateRequestConditionReady,
		Status: cmmeta.ConditionFalse,
		Reason: cmapi.CertificateRequestReasonFailed,
	}) {
		log.V(4).Info("CertificateRequest is Failed. Ignoring.")
		return ctrl.Result{}, nil
	}
	// Ignore CertificateRequest if it already has a Denied Ready Reason
	if cmapiutil.CertificateRequestHasCondition(&cr, cmapi.CertificateRequestCondition{
		Type:   cmapi.CertificateRequestConditionReady,
		Status: cmmeta.ConditionFalse,
		Reason: cmapi.CertificateRequestReasonDenied,
	}) {
		log.V(4).Info("CertificateRequest already has a Ready condition with Denied Reason. Ignoring.")
		return ctrl.Result{}, nil
	}

	// If CertificateRequest has been denied, mark the CertificateRequest as
	// Ready=Denied and set FailureTime if not already.
	if cmapiutil.CertificateRequestIsDenied(&cr) {
		log.V(4).Info("CertificateRequest has been denied. Marking as failed.")

		if cr.Status.FailureTime == nil {
			nowTime := metav1.NewTime(r.Clock.Now())
			cr.Status.FailureTime = &nowTime
		}

		message := "The CertificateRequest was denied by an approval controller"
		return ctrl.Result{}, r.SetStatus(ctx, &cr, cmmeta.ConditionFalse, cmapi.CertificateRequestReasonDenied, message)
	}

	if r.CheckApprovedCondition {
		// If CertificateRequest has not been approved, exit early.
		if !cmapiutil.CertificateRequestIsApproved(&cr) {
			log.V(4).Info("certificate request has not been approved")
			return ctrl.Result{}, nil
		}
	}

	// If the certificate data is already set then we skip this request as it
	// has already been completed in the past.
	if len(cr.Status.Certificate) > 0 {
		log.V(4).Info("existing certificate data found in status, skipping already completed CertificateRequest")
		return ctrl.Result{}, nil
	}

	adcsReq := new(api.AdcsRequest)
	// Check if AdcsRequest with the same name already exists
	err = r.Client.Get(ctx, req.NamespacedName, adcsReq)
	if err != nil {
		if !apimacherrors.IsNotFound(err) {
			log.Error(err, "failed to check for existing AdcsRequest resource")
			return ctrl.Result{}, err
		}
	}

	if err == nil {
		log.Info("AdcsRequest already exists")
		// The ADCS Request already exists. If the CSR is different we delete it and create a new one
		if !RequestDiffers(adcsReq, &cr) {
			log.Info("No change in request")
			return ctrl.Result{}, nil
		}
		log.Info("AdcsRequest differs. Deleting.")
		// NOTE: Remember that CertificateRequest name contains its CSR hash so the name
		// is usually unique for each CSR.
		// So, this is actually a rare case because any change in Certificate will produce
		// new CertificateRequest with different name.
		if err := r.Client.Delete(ctx, adcsReq); err != nil {
			log.Error(err, "failed to delete existing AdcsRequest")
		}
	}

	log.Info("Creating new AdcsRequest")
	err = r.createAdcsRequest(ctx, &cr)
	if err != nil {
		return ctrl.Result{}, err
	}
	r.SetStatus(ctx, &cr, cmmeta.ConditionFalse, cmapi.CertificateRequestReasonPending, "Processing ADCS request")
	return ctrl.Result{}, nil
}

func (r *CertificateRequestReconciler) createAdcsRequest(ctx context.Context, cmRequest *cmapi.CertificateRequest) error {
	spec := api.AdcsRequestSpec{
		CSRPEM:    cmRequest.Spec.Request,
		IssuerRef: cmRequest.Spec.IssuerRef,
	}
	return r.Create(ctx, &api.AdcsRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:            cmRequest.Name,
			Namespace:       cmRequest.Namespace,
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(cmRequest, certificateRequestGvk)},
		},
		Spec: spec,
	})
}

func (r *CertificateRequestReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&cmapi.CertificateRequest{}).
		Complete(r)
}

func RequestDiffers(adcsReq *api.AdcsRequest, certReq *cmapi.CertificateRequest) bool {
	a := adcsReq.Spec.CSRPEM
	b := certReq.Spec.Request
	if len(a) != len(b) {
		return true
	}
	for i, v := range a {
		if v != b[i] {
			return true
		}
	}
	return false
}

func (r *CertificateRequestReconciler) GetCertificateRequest(ctx context.Context, key client.ObjectKey) (cmapi.CertificateRequest, error) {
	cr := new(cmapi.CertificateRequest)
	if err := r.Client.Get(ctx, key, cr); err != nil {
		// We don't log error here as this is probably the 'NotFound'
		// case for deleted object. The AdcsRequest will be automatically deleted for cascading delete.
		//
		// The Manager will log other errors.
		return *cr, err
	}
	return *cr, nil
}

func (r *CertificateRequestReconciler) SetStatus(ctx context.Context, cr *cmapi.CertificateRequest, status cmmeta.ConditionStatus, reason, message string, args ...interface{}) error {
	completeMessage := fmt.Sprintf(message, args...)
	cmapiutil.SetCertificateRequestCondition(cr, cmapi.CertificateRequestConditionReady, status, reason, completeMessage)

	// Fire an Event to additionally inform users of the change
	eventType := core.EventTypeNormal
	if status == cmmeta.ConditionFalse {
		eventType = core.EventTypeWarning
	}
	r.Recorder.Event(cr, eventType, reason, completeMessage)

	return r.Client.Status().Update(ctx, cr)
}
// ClusterAdcsIssuerReconciler reconciles a ClusterAdcsIssuer object
type ClusterAdcsIssuerReconciler struct {
	client.Client
	Log logr.Logger
}

// +kubebuilder:rbac:groups=adcs.certmanager.csf.nokia.com,resources=clusteradcsissuers,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=adcs.certmanager.csf.nokia.com,resources=clusteradcsissuers/status,verbs=get;update;patch

func (r *ClusterAdcsIssuerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := r.Log.WithValues("clusteradcsissuer", req.NamespacedName)

	// your logic here

	// Fetch the ClusterAdcsIssuer resource being reconciled
	issuer := new(adcsv1.ClusterAdcsIssuer)
	if err := r.Client.Get(ctx, req.NamespacedName, issuer); err != nil {
		// We don't log error here as this is probably the 'NotFound'
		// case for deleted object. The AdcsRequest will be automatically deleted for cascading delete.
		//
		// The Manager will log other errors.
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	log.Info("Registered cluster issuer")

	return ctrl.Result{}, nil
}

func (r *ClusterAdcsIssuerReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&adcsv1.ClusterAdcsIssuer{}).
		Complete(r)
}

type AdcsIssuerSpec struct {
	// INSERT ADDITIONAL SPEC FIELDS - desired state of cluster
	// Important: Run "make" to regenerate code after modifying this file

	// URL is the base URL for the ADCS instance
	URL string `json:"url"`

	// CredentialsRef is a reference to a Secret containing the username and
	// password for the ADCS server.
	// The secret must contain two keys, 'username' and 'password'.
	CredentialsRef LocalObjectReference `json:"credentialsRef"`

	// CABundle is a PEM encoded TLS certifiate to use to verify connections to
	// the ADCS server.
	// +optional
	CABundle []byte `json:"caBundle,omitempty"`

	// How often to check for request status in the server (in time.ParseDuration() format)
	// Default 6 hours.
	// +optional
	StatusCheckInterval string `json:"statusCheckInterval,omitempty"`

	// How often to retry in case of communication errors (in time.ParseDuration() format)
	// Default 1 hour.
	// +optional
	RetryInterval string `json:"retryInterval,omitempty"`
}

// AdcsIssuerStatus defines the observed state of AdcsIssuer
type AdcsIssuerStatus struct {
	// INSERT ADDITIONAL STATUS FIELD - define observed state of cluster
	// Important: Run "make" to regenerate code after modifying this file
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:path=adcsissuers,scope=Namespaced
// +kubebuilder:subresource:status

// AdcsIssuer is the Schema for the adcsissuers API
type AdcsIssuer struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AdcsIssuerSpec   `json:"spec,omitempty"`
	Status AdcsIssuerStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// AdcsIssuerList contains a list of AdcsIssuer
type AdcsIssuerList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AdcsIssuer `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AdcsIssuer{}, &AdcsIssuerList{})
}

var log = logf.Log.WithName("adcsissuer-resource")

func (r *AdcsIssuer) SetupWebhookWithManager(mgr ctrl.Manager) error {
	return ctrl.NewWebhookManagedBy(mgr).
		For(r).
		Complete()
}

// +kubebuilder:webhook:path=/mutate-adcs-certmanager-csf-nokia-com-v1-adcsissuer,mutating=true,failurePolicy=fail,groups=adcs.certmanager.csf.nokia.com,resources=adcsissuer,verbs=create;update,versions=v1,name=adcsissuer-mutation.adcs.certmanager.csf.nokia.com,sideEffects=None,admissionReviewVersions=v1

var _ webhook.Defaulter = &AdcsIssuer{}

// Default implements webhook.Defaulter so a webhook will be registered for the type
func (r *AdcsIssuer) Default() {
	log.Info("default", "name", r.Name)

	if r.Spec.StatusCheckInterval == "" {
		r.Spec.StatusCheckInterval = "6h"
	}
	if r.Spec.RetryInterval == "" {
		r.Spec.RetryInterval = "1h"
	}
}

// +kubebuilder:webhook:verbs=create;update,path=/validate-adcs-certmanager-csf-nokia-com-v1-adcsissuer,mutating=false,failurePolicy=fail,groups=adcs.certmanager.csf.nokia.com,resources=adcsissuer,versions=v1,name=adcsissuer-validation.adcs.certmanager.csf.nokia.com,sideEffects=None,admissionReviewVersions=v1

var _ webhook.Validator = &AdcsIssuer{}

// ValidateCreate implements webhook.Validator so a webhook will be registered for the type
func (r *AdcsIssuer) ValidateCreate() error {
	log.Info("validate create", "name", r.Name)

	return r.validateAdcsIssuer()
}

// ValidateUpdate implements webhook.Validator so a webhook will be registered for the type
func (r *AdcsIssuer) ValidateUpdate(old runtime.Object) error {
	log.Info("validate update", "name", r.Name)

	return r.validateAdcsIssuer()
}

// ValidateDelete implements webhook.Validator so a webhook will be registered for the type
func (r *AdcsIssuer) ValidateDelete() error {
	log.Info("validate delete", "name", r.Name)

	return nil
}

func (r *AdcsIssuer) validateAdcsIssuer() error {
	var allErrs field.ErrorList

	// Validate RetryInterval
	_, err := time.ParseDuration(r.Spec.RetryInterval)
	if err != nil {
		allErrs = append(allErrs, field.Invalid(field.NewPath("spec").Child("retryInterval"), r.Spec.RetryInterval, err.Error()))
	}

	// Validate Status Check Interval
	_, err = time.ParseDuration(r.Spec.StatusCheckInterval)
	if err != nil {
		allErrs = append(allErrs, field.Invalid(field.NewPath("spec").Child("statusCheckInterval"), r.Spec.StatusCheckInterval, err.Error()))
	}

	// Validate URL. Must be valide http or https URL
	re := regexp.MustCompile(`(http|https):\/\/([\w\-_]+(?:(?:\.[\w\-_]+)+))([\w\-\.,@?^=%&amp;:/~\+#]*[\w\-\@?^=%&amp;/~\+#])?`)
	if !re.MatchString(r.Spec.URL) {
		allErrs = append(allErrs, field.Invalid(field.NewPath("spec").Child("url"), r.Spec.URL, "Invalid URL format. Must be valid 'http://' or 'https://' URL."))
	}

	// Validate CA Bundle. Must be a valid certificate PEM.
	_, err = pki.DecodeX509CertificateBytes(r.Spec.CABundle)
	if err != nil {
		allErrs = append(allErrs, field.Invalid(field.NewPath("spec").Child("caBundle"), r.Spec.CABundle, err.Error()))
	}

	// TODO: Validate credentials secret name?

	if len(allErrs) == 0 {
		return nil
	}
	return apierrors.NewInvalid(
		schema.GroupKind{Group: "adcs.certmanager.csf.nokia.com", Kind: "AdcsIssuer"},
		r.Name, allErrs)

}

type AdcsRequestSpec struct {
	// INSERT ADDITIONAL SPEC FIELDS - desired state of cluster
	// Important: Run "make" to regenerate code after modifying this file

	// Certificate signing request bytes in PEM encoding.
	// This will be used when finalizing the request.
	// This field must be set on the request.
	CSRPEM []byte `json:"csr"`

	// IssuerRef references a properly configured AdcsIssuer which should
	// be used to serve this AdcsRequest.
	// If the Issuer does not exist, processing will be retried.
	// If the Issuer is not an 'ADCS' Issuer, an error will be returned and the
	// ADCSRequest will be marked as failed.
	IssuerRef cmmeta.ObjectReference `json:"issuerRef"`
}

// AdcsRequestStatus defines the observed state of AdcsRequest
type AdcsRequestStatus struct {
	// INSERT ADDITIONAL STATUS FIELD - define observed state of cluster
	// Important: Run "make" to regenerate code after modifying this file

	// ID of the Request assigned by the ADCS.
	// This will initially be empty when the resource is first created.
	// The ADCSRequest controller will populate this field when the Request is accepted by ADCS.
	// This field will be immutable after it is initially set.
	// +optional
	Id string `json:"id,omitempty"`

	// State contains the current state of this ADCSRequest resource.
	// States 'ready' and 'rejected' are 'final'
	// +optional
	State State `json:"state,omitempty"`

	// Reason optionally provides more information about a why the AdcsRequest is in
	// the current state.
	// +optional
	Reason string `json:"reason,omitempty"`
}

// State represents the state of an ADCSRequest.
// Clients utilising this type must also gracefully handle unknown
// values, as the contents of this enumeration may be added to over time.
// +kubebuilder:validation:Enum=pending;ready;errored;rejected
type State string

const (
	// It is used to represent an unrecognised value.
	Unknown State = ""

	// If a request is marked 'Pending', is's waiting for acceptance on the ADCS.
	// This is a transient state.
	Pending State = "pending"

	// If a request  is 'ready', the certificate has been issued by the ADCS server.
	// This is a final state.
	Ready State = "ready"

	// Errored signifies that the ADCS request has errored for some reason.
	// This is a catch-all state, and is used for marking internal cert-manager
	// errors such as validation failures.
	// This is a final state.
	Errored State = "errored"

	// The 'rejected' state is used when ADCS denied signing the request.
	Rejected State = "rejected"
)

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:path=adcsrequests,scope=Namespaced
// +kubebuilder:printcolumn:name="State",type="string",JSONPath=".status.state"

// AdcsRequest is the Schema for the adcsrequests API
type AdcsRequest struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AdcsRequestSpec   `json:"spec,omitempty"`
	Status AdcsRequestStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// AdcsRequestList contains a list of AdcsRequest
type AdcsRequestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AdcsRequest `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AdcsRequest{}, &AdcsRequestList{})
}

type ClusterAdcsIssuerSpec struct {
	// INSERT ADDITIONAL SPEC FIELDS - desired state of cluster
	// Important: Run "make" to regenerate code after modifying this file

	// URL is the base URL for the ADCS instance
	URL string `json:"url"`

	// CredentialsRef is a reference to a Secret containing the username and
	// password for the ADCS server.
	// The secret must contain two keys, 'username' and 'password'.
	CredentialsRef LocalObjectReference `json:"credentialsRef"`

	// CABundle is a PEM encoded TLS certifiate to use to verify connections to
	// the ADCS server.
	// +optional
	CABundle []byte `json:"caBundle,omitempty"`

	// How often to check for request status in the server (in time.ParseDuration() format)
	// Default 6 hours.
	// +optional
	StatusCheckInterval string `json:"statusCheckInterval,omitempty"`

	// How often to retry in case of communication errors (in time.ParseDuration() format)
	// Default 1 hour.
	// +optional
	RetryInterval string `json:"retryInterval,omitempty"`
}

// ClusterAdcsIssuerStatus defines the observed state of ClusterAdcsIssuer
type ClusterAdcsIssuerStatus struct {
	// INSERT ADDITIONAL STATUS FIELD - define observed state of cluster
	// Important: Run "make" to regenerate code after modifying this file
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:path=clusteradcsissuers,scope=Cluster
// +kubebuilder:subresource:status

// ClusterAdcsIssuer is the Schema for the clusteradcsissuers API
type ClusterAdcsIssuer struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ClusterAdcsIssuerSpec   `json:"spec,omitempty"`
	Status ClusterAdcsIssuerStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ClusterAdcsIssuerList contains a list of ClusterAdcsIssuer
type ClusterAdcsIssuerList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ClusterAdcsIssuer `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ClusterAdcsIssuer{}, &ClusterAdcsIssuerList{})
}

// log is for logging in this package.
var clusteradcsissuerlog = logf.Log.WithName("clusteradcsissuer-resource")

func (r *ClusterAdcsIssuer) SetupWebhookWithManager(mgr ctrl.Manager) error {
	return ctrl.NewWebhookManagedBy(mgr).
		For(r).
		Complete()
}

// EDIT THIS FILE!  THIS IS SCAFFOLDING FOR YOU TO OWN!

// +kubebuilder:webhook:path=/mutate-batch-certmanager-csf-nokia-com-v1-clusteradcsissuer,mutating=true,failurePolicy=fail,groups=batch.certmanager.csf.nokia.com,resources=clusteradcsissuers,verbs=create;update,versions=v1,name=mclusteradcsissuer.kb.io,sideEffects=None,admissionReviewVersions=v1

var _ webhook.Defaulter = &ClusterAdcsIssuer{}

// Default implements webhook.Defaulter so a webhook will be registered for the type
func (r *ClusterAdcsIssuer) Default() {
	clusteradcsissuerlog.Info("default", "name", r.Name)

	if r.Spec.StatusCheckInterval == "" {
		r.Spec.StatusCheckInterval = "6h"
	}
	if r.Spec.RetryInterval == "" {
		r.Spec.RetryInterval = "1h"
	}
}

// TODO(user): change verbs to "verbs=create;update;delete" if you want to enable deletion validation.
// +kubebuilder:webhook:verbs=create;update,path=/validate-batch-certmanager-csf-nokia-com-v1-clusteradcsissuer,mutating=false,failurePolicy=fail,groups=batch.certmanager.csf.nokia.com,resources=clusteradcsissuers,versions=v1,name=vclusteradcsissuer.kb.io,sideEffects=None,admissionReviewVersions=v1

var _ webhook.Validator = &ClusterAdcsIssuer{}

// ValidateCreate implements webhook.Validator so a webhook will be registered for the type
func (r *ClusterAdcsIssuer) ValidateCreate() error {
	clusteradcsissuerlog.Info("validate create", "name", r.Name)

	return r.validateClusterAdcsIssuer()
}

// ValidateUpdate implements webhook.Validator so a webhook will be registered for the type
func (r *ClusterAdcsIssuer) ValidateUpdate(old runtime.Object) error {
	clusteradcsissuerlog.Info("validate update", "name", r.Name)

	return r.validateClusterAdcsIssuer()
}

// ValidateDelete implements webhook.Validator so a webhook will be registered for the type
func (r *ClusterAdcsIssuer) ValidateDelete() error {
	clusteradcsissuerlog.Info("validate delete", "name", r.Name)

	return r.validateClusterAdcsIssuer()
}

func (r *ClusterAdcsIssuer) validateClusterAdcsIssuer() error {
	var allErrs field.ErrorList

	// Validate RetryInterval
	_, err := time.ParseDuration(r.Spec.RetryInterval)
	if err != nil {
		allErrs = append(allErrs, field.Invalid(field.NewPath("spec").Child("retryInterval"), r.Spec.RetryInterval, err.Error()))
	}

	// Validate Status Check Interval
	_, err = time.ParseDuration(r.Spec.StatusCheckInterval)
	if err != nil {
		allErrs = append(allErrs, field.Invalid(field.NewPath("spec").Child("statusCheckInterval"), r.Spec.StatusCheckInterval, err.Error()))
	}

	// Validate URL. Must be valide http or https URL
	re := regexp.MustCompile(`(http|https):\/\/([\w\-_]+(?:(?:\.[\w\-_]+)+))([\w\-\.,@?^=%&amp;:/~\+#]*[\w\-\@?^=%&amp;/~\+#])?`)
	if !re.MatchString(r.Spec.URL) {
		allErrs = append(allErrs, field.Invalid(field.NewPath("spec").Child("url"), r.Spec.URL, "Invalid URL format. Must be valid 'http://' or 'https://' URL."))
	}

	// Validate CA Bundle. Must be a valid certificate PEM.
	_, err = pki.DecodeX509CertificateBytes(r.Spec.CABundle)
	if err != nil {
		allErrs = append(allErrs, field.Invalid(field.NewPath("spec").Child("caBundle"), r.Spec.CABundle, err.Error()))
	}

	// TODO: Validate credentials secret name?

	if len(allErrs) == 0 {
		return nil
	}
	return apierrors.NewInvalid(
		schema.GroupKind{Group: "adcs.certmanager.csf.nokia.com", Kind: "AdcsIssuer"},
		r.Name, allErrs)

}


type LocalObjectReference struct {
	// Name of the referent.
	Name string `json:"name"`
}
type AdcsRequestSpec struct {
	// INSERT ADDITIONAL SPEC FIELDS - desired state of cluster
	// Important: Run "make" to regenerate code after modifying this file

	// Certificate signing request bytes in PEM encoding.
	// This will be used when finalizing the request.
	// This field must be set on the request.
	CSRPEM []byte `json:"csr"`

	// IssuerRef references a properly configured AdcsIssuer which should
	// be used to serve this AdcsRequest.
	// If the Issuer does not exist, processing will be retried.
	// If the Issuer is not an 'ADCS' Issuer, an error will be returned and the
	// ADCSRequest will be marked as failed.
	IssuerRef cmmeta.ObjectReference `json:"issuerRef"`
}

// AdcsRequestStatus defines the observed state of AdcsRequest
type AdcsRequestStatus struct {
	// INSERT ADDITIONAL STATUS FIELD - define observed state of cluster
	// Important: Run "make" to regenerate code after modifying this file

	// ID of the Request assigned by the ADCS.
	// This will initially be empty when the resource is first created.
	// The ADCSRequest controller will populate this field when the Request is accepted by ADCS.
	// This field will be immutable after it is initially set.
	// +optional
	Id string `json:"id,omitempty"`

	// State contains the current state of this ADCSRequest resource.
	// States 'ready' and 'rejected' are 'final'
	// +optional
	State State `json:"state,omitempty"`

	// Reason optionally provides more information about a why the AdcsRequest is in
	// the current state.
	// +optional
	Reason string `json:"reason,omitempty"`
}

// State represents the state of an ADCSRequest.
// Clients utilising this type must also gracefully handle unknown
// values, as the contents of this enumeration may be added to over time.
// +kubebuilder:validation:Enum=pending;ready;errored;rejected
type State string

const (
	// It is used to represent an unrecognised value.
	Unknown State = ""

	// If a request is marked 'Pending', is's waiting for acceptance on the ADCS.
	// This is a transient state.
	Pending State = "pending"

	// If a request  is 'ready', the certificate has been issued by the ADCS server.
	// This is a final state.
	Ready State = "ready"

	// Errored signifies that the ADCS request has errored for some reason.
	// This is a catch-all state, and is used for marking internal cert-manager
	// errors such as validation failures.
	// This is a final state.
	Errored State = "errored"

	// The 'rejected' state is used when ADCS denied signing the request.
	Rejected State = "rejected"
)

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:path=adcsrequests,scope=Namespaced
// +kubebuilder:printcolumn:name="State",type="string",JSONPath=".status.state"

// AdcsRequest is the Schema for the adcsrequests API
type AdcsRequest struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AdcsRequestSpec   `json:"spec,omitempty"`
	Status AdcsRequestStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// AdcsRequestList contains a list of AdcsRequest
type AdcsRequestList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AdcsRequest `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AdcsRequest{}, &AdcsRequestList{})
}
var log = logf.Log.WithName("adcsissuer-resource")

func (r *AdcsIssuer) SetupWebhookWithManager(mgr ctrl.Manager) error {
	return ctrl.NewWebhookManagedBy(mgr).
		For(r).
		Complete()
}

// +kubebuilder:webhook:path=/mutate-adcs-certmanager-csf-nokia-com-v1-adcsissuer,mutating=true,failurePolicy=fail,groups=adcs.certmanager.csf.nokia.com,resources=adcsissuer,verbs=create;update,versions=v1,name=adcsissuer-mutation.adcs.certmanager.csf.nokia.com,sideEffects=None,admissionReviewVersions=v1

var _ webhook.Defaulter = &AdcsIssuer{}

// Default implements webhook.Defaulter so a webhook will be registered for the type
func (r *AdcsIssuer) Default() {
	log.Info("default", "name", r.Name)

	if r.Spec.StatusCheckInterval == "" {
		r.Spec.StatusCheckInterval = "6h"
	}
	if r.Spec.RetryInterval == "" {
		r.Spec.RetryInterval = "1h"
	}
}

// +kubebuilder:webhook:verbs=create;update,path=/validate-adcs-certmanager-csf-nokia-com-v1-adcsissuer,mutating=false,failurePolicy=fail,groups=adcs.certmanager.csf.nokia.com,resources=adcsissuer,versions=v1,name=adcsissuer-validation.adcs.certmanager.csf.nokia.com,sideEffects=None,admissionReviewVersions=v1

var _ webhook.Validator = &AdcsIssuer{}

// ValidateCreate implements webhook.Validator so a webhook will be registered for the type
func (r *AdcsIssuer) ValidateCreate() error {
	log.Info("validate create", "name", r.Name)

	return r.validateAdcsIssuer()
}

// ValidateUpdate implements webhook.Validator so a webhook will be registered for the type
func (r *AdcsIssuer) ValidateUpdate(old runtime.Object) error {
	log.Info("validate update", "name", r.Name)

	return r.validateAdcsIssuer()
}

// ValidateDelete implements webhook.Validator so a webhook will be registered for the type
func (r *AdcsIssuer) ValidateDelete() error {
	log.Info("validate delete", "name", r.Name)

	return nil
}

func (r *AdcsIssuer) validateAdcsIssuer() error {
	var allErrs field.ErrorList

	// Validate RetryInterval
	_, err := time.ParseDuration(r.Spec.RetryInterval)
	if err != nil {
		allErrs = append(allErrs, field.Invalid(field.NewPath("spec").Child("retryInterval"), r.Spec.RetryInterval, err.Error()))
	}

	// Validate Status Check Interval
	_, err = time.ParseDuration(r.Spec.StatusCheckInterval)
	if err != nil {
		allErrs = append(allErrs, field.Invalid(field.NewPath("spec").Child("statusCheckInterval"), r.Spec.StatusCheckInterval, err.Error()))
	}

	// Validate URL. Must be valide http or https URL
	re := regexp.MustCompile(`(http|https):\/\/([\w\-_]+(?:(?:\.[\w\-_]+)+))([\w\-\.,@?^=%&amp;:/~\+#]*[\w\-\@?^=%&amp;/~\+#])?`)
	if !re.MatchString(r.Spec.URL) {
		allErrs = append(allErrs, field.Invalid(field.NewPath("spec").Child("url"), r.Spec.URL, "Invalid URL format. Must be valid 'http://' or 'https://' URL."))
	}

	// Validate CA Bundle. Must be a valid certificate PEM.
	_, err = pki.DecodeX509CertificateBytes(r.Spec.CABundle)
	if err != nil {
		allErrs = append(allErrs, field.Invalid(field.NewPath("spec").Child("caBundle"), r.Spec.CABundle, err.Error()))
	}

	// TODO: Validate credentials secret name?

	if len(allErrs) == 0 {
		return nil
	}
	return apierrors.NewInvalid(
		schema.GroupKind{Group: "adcs.certmanager.csf.nokia.com", Kind: "AdcsIssuer"},
		r.Name, allErrs)

}
type AdcsIssuerSpec struct {
	// INSERT ADDITIONAL SPEC FIELDS - desired state of cluster
	// Important: Run "make" to regenerate code after modifying this file

	// URL is the base URL for the ADCS instance
	URL string `json:"url"`

	// CredentialsRef is a reference to a Secret containing the username and
	// password for the ADCS server.
	// The secret must contain two keys, 'username' and 'password'.
	CredentialsRef LocalObjectReference `json:"credentialsRef"`

	// CABundle is a PEM encoded TLS certifiate to use to verify connections to
	// the ADCS server.
	// +optional
	CABundle []byte `json:"caBundle,omitempty"`

	// How often to check for request status in the server (in time.ParseDuration() format)
	// Default 6 hours.
	// +optional
	StatusCheckInterval string `json:"statusCheckInterval,omitempty"`

	// How often to retry in case of communication errors (in time.ParseDuration() format)
	// Default 1 hour.
	// +optional
	RetryInterval string `json:"retryInterval,omitempty"`
}

// AdcsIssuerStatus defines the observed state of AdcsIssuer
type AdcsIssuerStatus struct {
	// INSERT ADDITIONAL STATUS FIELD - define observed state of cluster
	// Important: Run "make" to regenerate code after modifying this file
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:path=adcsissuers,scope=Namespaced
// +kubebuilder:subresource:status

// AdcsIssuer is the Schema for the adcsissuers API
type AdcsIssuer struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   AdcsIssuerSpec   `json:"spec,omitempty"`
	Status AdcsIssuerStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// AdcsIssuerList contains a list of AdcsIssuer
type AdcsIssuerList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []AdcsIssuer `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AdcsIssuer{}, &AdcsIssuerList{})
}
type AdcsResponseStatus int

const (
	Unknown  AdcsResponseStatus = 0
	Pending  AdcsResponseStatus = 1
	Ready    AdcsResponseStatus = 2
	Errored  AdcsResponseStatus = 3
	Rejected AdcsResponseStatus = 4
)

type AdcsCertsrv interface {
	// Request new certificate.
	// Returns (cert status, certificate or description, id, error)
	// If cert status is 'Unknown' the state of the certificate info couldn't be obtained from  certsrv. Check for error.
	// If cert status is 'Ready' the cert is returned immediately in 'certificate'.
	// If cert status is 'Pending' the cert can be obtained later with getExistingCertificate using the 'id' (see 'description' for more details)
	// If cert status is 'Error' see 'description' for details.
	RequestCertificate(csr string, template string) (AdcsResponseStatus, string, string, error)

	// Get previously requested certicate from Certserv
	// Returns (cert status, certificate or description, id, error)
	// If cert status is 'Unknown' the state of the certificate info couldn't be obtained from certsrv. Check for error.
	// If cert status is 'Ready' the cert is returned in 'certificate'.
	// If cert status is 'Pending' the cert can be obtained later with getExistingCertificate using the 'id' (see 'description' for more details)
	// If cert status is 'Error' see 'description' for details.
	GetExistingCertificate(id string) (AdcsResponseStatus, string, string, error)

	// Get the certsrv' CA cert
	// Returns ( certificate, error)
	GetCaCertificate() (string, error)

	// Get the certsrv' CA chain
	// Returns (certificate, error)
	GetCaCertificateChain() (string, error)
}
const (
	defaultWebhooksPort int = 9443
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	_ = clientgoscheme.AddToScheme(scheme)
	_ = certmanager.AddToScheme(scheme)
	_ = adcsv1.AddToScheme(scheme)
	// +kubebuilder:scaffold:scheme
}

func main() {
	// prevent logging into file by glog
	flag.Set("logtostderr", "true")
	// prevent logging into file by klog
	klog.SetOutput(os.Stdout)

	var metricsAddr string
	var healthcheckAddr string
	var webhooksPort string
	var enableLeaderElection bool
	var clusterResourceNamespace string
	var disableApprovedCheck bool
	flag.StringVar(&metricsAddr, "metrics-addr", ":8080", "The address the metric endpoint binds to.")
	flag.StringVar(&healthcheckAddr, "healthcheck-addr", ":8081", "The address the healthcheck endpoints binds to.")
	flag.StringVar(&webhooksPort, "webhooks-port", strconv.Itoa(defaultWebhooksPort), "Port for webhooks requests.")
	flag.BoolVar(&disableApprovedCheck, "disable-approved-check", false,
		"Disables waiting for CertificateRequests to have an approved condition before signing.")

	port, err := strconv.Atoi(webhooksPort)
	if err != nil {
		setupLog.Error(err, "invalid webhooks port. Using default.")
		port = defaultWebhooksPort
	}
	flag.BoolVar(&enableLeaderElection, "enable-leader-election", false,
		"Enable leader election for controller manager. Enabling this will ensure there is only one active controller manager.")
	flag.StringVar(&clusterResourceNamespace, "cluster-resource-namespace", "kube-system", "Namespace where cluster-level resources are stored.")

	// Options for configuring logging
	opts := zap.Options{}
	opts.BindFlags(flag.CommandLine)

	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		MetricsBindAddress:     metricsAddr,
		HealthProbeBindAddress: healthcheckAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "adcs-issuer-controller",
		Port:                   port,
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	mgr.AddHealthzCheck("healthz", healthcheck.HealthCheck)
	mgr.AddReadyzCheck("readyz", healthcheck.HealthCheck)
	certificateRequestReconciler := &controllers.CertificateRequestReconciler{
		Client:   mgr.GetClient(),
		Log:      ctrl.Log.WithName("controllers").WithName("CertificateRequest"),
		Recorder: mgr.GetEventRecorderFor("adcs-certificaterequests-controller"),

		Clock:                  clock.RealClock{},
		CheckApprovedCondition: !disableApprovedCheck,
	}
	if err = (certificateRequestReconciler).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "CertificateRequest")
		os.Exit(1)
	}

	if err = (&controllers.AdcsRequestReconciler{
		Client: mgr.GetClient(),
		Log:    ctrl.Log.WithName("controllers").WithName("AdcsRequest"),
		IssuerFactory: issuers.IssuerFactory{
			Client:                   mgr.GetClient(),
			Log:                      ctrl.Log.WithName("factories").WithName("AdcsIssuer"),
			ClusterResourceNamespace: clusterResourceNamespace,
		},
		Recorder:                     mgr.GetEventRecorderFor("adcs-requests-controller"),
		CertificateRequestController: certificateRequestReconciler,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "AdcsRequest")
		os.Exit(1)
	}

	if err = (&controllers.AdcsIssuerReconciler{
		Client: mgr.GetClient(),
		Log:    ctrl.Log.WithName("controllers").WithName("AdcsIssuer"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "AdcsIssuer")
		os.Exit(1)
	}

	if err = (&adcsv1.AdcsIssuer{}).SetupWebhookWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create webhook", "webhook", "AdcsIssuer")
		os.Exit(1)
	}

	if err = (&controllers.ClusterAdcsIssuerReconciler{
		Client: mgr.GetClient(),
		Log:    ctrl.Log.WithName("controllers").WithName("ClusterAdcsIssuer"),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "ClusterAdcsIssuer")
		os.Exit(1)
	}

	if err = (&adcsv1.ClusterAdcsIssuer{}).SetupWebhookWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create webhook", "webhook", "ClusterAdcsIssuer")
		os.Exit(1)
	}
	// +kubebuilder:scaffold:builder

	setupLog.Info("starting manager")
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
}