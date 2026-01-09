using System;

namespace AdcsV2
{
    public enum RequestState
    {
        Unknown = 0,
        Pending,
        Ready,
        Errored,
        Rejected
    }

    public class AdcsRequest
    {
        public string Id { get; set; } = Guid.NewGuid().ToString(); // Internal tracking ID
        public string TemplateName { get; set; } = "BasicSSLWebServer";
        public string CsrPem { get; set; } // The CSR content
        
        // Status tracking
        public string AdcsRequestId { get; set; } // The ID assigned by ADCS (e.g., "1042")
        public RequestState State { get; set; } = RequestState.Unknown;
        public string StatusMessage { get; set; }
        public string ResultCertificate { get; set; } // Base64 or PEM certificate
    }

    public class AdcsConfig
    {
        public string BaseUrl { get; set; } // e.g., "https://ca.example.com/certsrv"
        public string Username { get; set; }
        public string Password { get; set; }
        public bool AllowInsecureSsl { get; set; }
        public string RetryInterval { get; set; } = "1h"; // Go-style duration strings
        public string StatusCheckInterval { get; set; } = "6h";
    }
}