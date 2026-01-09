using k8s;
using k8s.Models;
using Microsoft.Extensions.Logging;
using AdcsController.Entities;
using AdcsController.Services;

namespace AdcsController.Controllers
{
    public class AdcsRequestReconciler
    {
        private readonly IKubernetes _k8s;
        private readonly ILogger<AdcsRequestReconciler> _logger;
        // In a real app, use IHttpClientFactory to spawn clients per issuer
        private readonly IHttpClientFactory _clientFactory; 

        public AdcsRequestReconciler(IKubernetes k8s, ILogger<AdcsRequestReconciler> logger, IHttpClientFactory clientFactory)
        {
            _k8s = k8s;
            _logger = logger;
            _clientFactory = clientFactory;
        }

        public async Task ReconcileAsync(AdcsRequest ar)
        {
            _logger.LogInformation("Processing ADCS Request: {Name}", ar.Metadata.Name);

            // 1. Get the Issuer defined in the Request
            var issuer = await GetIssuerAsync(ar.Spec.IssuerRef, ar.Metadata.NamespaceProperty);
            if (issuer == null)
            {
                _logger.LogError("Issuer not found");
                return;
            }

            // 2. Build the ADCS Client based on Issuer Spec
            var (username, password) = await GetCredentialsAsync(issuer.Spec.CredentialsRef.Name, ar.Metadata.NamespaceProperty);
            
            // Note: In production, cache this client instance
            var adcsClient = new NtlmCertsrv(issuer.Spec.Url, username, password, false, 
                LoggerFactory.Create(b => b.AddConsole()).CreateLogger<NtlmCertsrv>());

            // 3. Logic: Check Status vs Request
            AdcsResponseStatus status;
            string descOrCert, id, errorMsg = null;

            if (ar.Status?.State != null && ar.Status.State != "unknown")
            {
                if (ar.Status.State == "pending")
                {
                    // Check existing
                    (status, descOrCert, id, errorMsg) = await adcsClient.GetExistingCertificateAsync(ar.Status.Id);
                }
                else
                {
                    // Final state already reached
                    return; 
                }
            }
            else
            {
                // New Request
                (status, descOrCert, id, errorMsg) = await adcsClient.RequestCertificateAsync(ar.Spec.CsrPem, "BasicSSLWebServer");
            }

            if (errorMsg != null)
            {
                _logger.LogError("ADCS Error: {Error}", errorMsg);
                // In C# operators, we usually throw to trigger a requeue, or return a Result with RequeueAfter
                return; 
            }

            // 4. Update Status
            ar.Status ??= new AdcsRequestStatus();
            
            switch (status)
            {
                case AdcsResponseStatus.Pending:
                    ar.Status.State = "pending";
                    ar.Status.Id = id;
                    ar.Status.Reason = descOrCert;
                    // TODO: Requeue after CheckInterval
                    break;
                case AdcsResponseStatus.Ready:
                    ar.Status.State = "ready";
                    ar.Status.Id = id;
                    ar.Status.Reason = "";
                    // In the Go code, the cert is stored in the Status of the *CertificateRequest*, 
                    // not strictly the AdcsRequest. The CertificateRequestReconciler would handle the copying.
                    break;
                case AdcsResponseStatus.Rejected:
                    ar.Status.State = "rejected";
                    ar.Status.Reason = descOrCert;
                    break;
                case AdcsResponseStatus.Errored:
                    ar.Status.State = "errored";
                    ar.Status.Reason = descOrCert;
                    break;
            }

            // Patch the status in K8s
            // await _k8s.PatchNamespacedCustomObjectStatusAsync(...) 
        }

        private async Task<AdcsIssuer> GetIssuerAsync(V1ObjectReference refObj, string ns)
        {
            // Logic to fetch AdcsIssuer or ClusterAdcsIssuer via _k8s client
            // Simplified for brevity
            return await Task.FromResult(new AdcsIssuer());
        }

        private async Task<(string user, string pass)> GetCredentialsAsync(string secretName, string ns)
        {
            var secret = await _k8s.ReadNamespacedSecretAsync(secretName, ns);
            var user = System.Text.Encoding.UTF8.GetString(secret.Data["username"]);
            var pass = System.Text.Encoding.UTF8.GetString(secret.Data["password"]);
            return (user, pass);
        }
    }
}