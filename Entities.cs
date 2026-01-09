using k8s.Models;
using System.Text.Json.Serialization;

namespace AdcsController.Entities
{
    // The Intermediate Request CRD
    [KubernetesEntity(Group = "adcs.certmanager.csf.nokia.com", ApiVersion = "v1", Kind = "AdcsRequest")]
    public class AdcsRequest : CustomResource<AdcsRequestSpec, AdcsRequestStatus>
    {
    }

    public class AdcsRequestSpec
    {
        [JsonPropertyName("csr")]
        public string CsrPem { get; set; }

        [JsonPropertyName("issuerRef")]
        public V1ObjectReference IssuerRef { get; set; }
    }

    public class AdcsRequestStatus
    {
        [JsonPropertyName("id")]
        public string Id { get; set; }

        [JsonPropertyName("state")]
        public string State { get; set; } // pending, ready, errored, rejected

        [JsonPropertyName("reason")]
        public string Reason { get; set; }
    }

    // The Issuer CRD
    [KubernetesEntity(Group = "adcs.certmanager.csf.nokia.com", ApiVersion = "v1", Kind = "AdcsIssuer")]
    public class AdcsIssuer : CustomResource<AdcsIssuerSpec, AdcsIssuerStatus>
    {
    }

    public class AdcsIssuerSpec
    {
        [JsonPropertyName("url")]
        public string Url { get; set; }

        [JsonPropertyName("credentialsRef")]
        public LocalObjectReference CredentialsRef { get; set; }

        [JsonPropertyName("caBundle")]
        public string CaBundle { get; set; } // Base64 PEM

        [JsonPropertyName("statusCheckInterval")]
        public string StatusCheckInterval { get; set; } = "6h";

        [JsonPropertyName("retryInterval")]
        public string RetryInterval { get; set; } = "1h";
    }
    
    public class LocalObjectReference 
    {
        [JsonPropertyName("name")]
        public string Name { get; set; }
    }

public class AdcsIssuerStatus { }
}
 