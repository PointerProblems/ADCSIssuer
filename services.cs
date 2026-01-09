using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;

namespace AdcsController.Services
{
    public enum AdcsResponseStatus
    {
        Unknown = 0,
        Pending = 1,
        Ready = 2,
        Errored = 3,
        Rejected = 4
    }

    public interface IAdcsCertsrv
    {
        Task<(AdcsResponseStatus Status, string CertOrDesc, string Id, string Error)> RequestCertificateAsync(string csr, string template);
        Task<(AdcsResponseStatus Status, string CertOrDesc, string Id, string Error)> GetExistingCertificateAsync(string id);
        Task<string> GetCaCertificateAsync();
        Task<string> GetCaCertificateChainAsync();
    }

    public class NtlmCertsrv : IAdcsCertsrv
    {
        private readonly string _url;
        private readonly HttpClient _httpClient;
        private readonly ILogger<NtlmCertsrv> _logger;

        private const string CertNewCer = "certnew.cer";
        private const string CertNewP7b = "certnew.p7b";
        private const string CertCarc = "certcarc.asp";
        private const string CertFnsh = "certfnsh.asp";

        private const string CtPkix = "application/pkix-cert";
        private const string CtPkcs7 = "application/x-pkcs7-certificates";
        private const string CtHtml = "text/html";

        public NtlmCertsrv(string url, string username, string password, bool verifySsl, ILogger<NtlmCertsrv> logger)
        {
            _url = url.TrimEnd('/');
            _logger = logger;

            var handler = new HttpClientHandler();
            
            // NTLM Configuration
            if (!string.IsNullOrEmpty(username) && !string.IsNullOrEmpty(password))
            {
                handler.Credentials = new NetworkCredential(username, password);
                handler.PreAuthenticate = true; // Attempt NTLM handshake immediately
            }

            // SSL Verification (InsecureSkipVerify equivalent)
            if (!verifySsl)
            {
                handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
            }

            _httpClient = new HttpClient(handler);
            _httpClient.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
        }

        public async Task<(AdcsResponseStatus, string, string, string)> RequestCertificateAsync(string csr, string template)
        {
            _logger.LogInformation("Requesting certificate for template {Template}", template);

            var fullUrl = $"{_url}/{CertFnsh}";
            
            // Prepare Form Data
            var formData = new List<KeyValuePair<string, string>>
            {
                new("Mode", "newreq"),
                new("CertRequest", csr),
                new("CertAttrib", $"CertificateTemplate:{template}"),
                new("FriendlyType", "Saved-Request Certificate"),
                new("TargetStoreFlags", "0"),
                new("SaveCert", "yes"),
                new("CertificateTemplate", template)
            };

            try
            {
                using var content = new FormUrlEncodedContent(formData);
                var response = await _httpClient.PostAsync(fullUrl, content);
                var bodyBytes = await response.Content.ReadAsByteArrayAsync();
                
                // If direct binary response (rare for initial request, but possible)
                if (response.Content.Headers.ContentType?.MediaType == CtPkix)
                {
                    return (AdcsResponseStatus.Ready, System.Text.Encoding.UTF8.GetString(bodyBytes), "none", null);
                }

                var bodyString = System.Text.Encoding.UTF8.GetString(bodyBytes);
                _logger.LogDebug("ADCS Response Body: {Body}", bodyString);

                // Regex matching for Request ID
                var reqIdMatch = Regex.Match(bodyString, @"certnew\.cer\?ReqID=([0-9]+)&");
                string certId = "";

                if (reqIdMatch.Success)
                {
                    certId = reqIdMatch.Groups[1].Value;
                }
                else
                {
                    var idMatch = Regex.Match(bodyString, @"Your Request Id is ([0-9]+)\.");
                    if (idMatch.Success)
                    {
                        certId = idMatch.Groups[1].Value;
                    }
                    else
                    {
                        var errorMatch = Regex.Match(bodyString, "The disposition message is \"([^\"]+)");
                        string errorMsg = errorMatch.Success ? errorMatch.Groups[1].Value : "Unknown error occurred";
                        _logger.LogError("Failed to obtain ID: {Error}", errorMsg);
                        return (AdcsResponseStatus.Unknown, "", "", errorMsg);
                    }
                }

                return await GetExistingCertificateAsync(certId);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "HTTP Error during RequestCertificate");
                return (AdcsResponseStatus.Unknown, "", "", ex.Message);
            }
        }

        public async Task<(AdcsResponseStatus, string, string, string)> GetExistingCertificateAsync(string id)
        {
            var fullUrl = $"{_url}/{CertNewCer}?ReqID={id}&ENC=b64";
            
            try
            {
                var response = await _httpClient.GetAsync(fullUrl);
                var contentType = response.Content.Headers.ContentType?.MediaType;
                var bodyBytes = await response.Content.ReadAsByteArrayAsync();

                if (response.StatusCode == HttpStatusCode.OK)
                {
                    if (contentType == CtHtml)
                    {
                        // Denied or Pending - Parse HTML
                        var bodyString = System.Text.Encoding.UTF8.GetString(bodyBytes);
                        
                        var dispMatch = Regex.Match(bodyString, @"Disposition message:[^\t]+\t\t([^\r\n]+)");
                        string dispMsg = dispMatch.Success ? dispMatch.Groups[1].Value : "unknown";

                        var status = AdcsResponseStatus.Errored;

                        if (Regex.IsMatch(bodyString, @".*Taken Under Submission*."))
                        {
                            status = AdcsResponseStatus.Pending;
                        }
                        else if (Regex.IsMatch(bodyString, @".*Denied by*."))
                        {
                            status = AdcsResponseStatus.Rejected;
                        }

                        // Get Last Status
                        var lastStatusMatch = Regex.Match(bodyString, @"LastStatus:[^\t]+\t\t([^\r\n]+)");
                        if (lastStatusMatch.Success)
                        {
                            dispMsg += " " + lastStatusMatch.Groups[1].Value;
                        }

                        return (status, dispMsg, id, null);
                    }
                    else if (contentType == CtPkix)
                    {
                        // Ready
                        return (AdcsResponseStatus.Ready, System.Text.Encoding.UTF8.GetString(bodyBytes), id, null);
                    }
                    else
                    {
                        return (AdcsResponseStatus.Unknown, "", id, $"Unexpected content type: {contentType}");
                    }
                }
                
                return (AdcsResponseStatus.Unknown, "", id, $"HTTP Status: {response.StatusCode}");
            }
            catch (Exception ex)
            {
                return (AdcsResponseStatus.Unknown, "", id, ex.Message);
            }
        }

        public async Task<string> GetCaCertificateAsync()
        {
            return await ObtainCaCertificate(CertNewCer, CtPkix);
        }

        public async Task<string> GetCaCertificateChainAsync()
        {
            return await ObtainCaCertificate(CertNewP7b, CtPkcs7);
        }

        private async Task<string> ObtainCaCertificate(string page, string expectedContentType)
        {
            // 1. Check renewal number
            var carcUrl = $"{_url}/{CertCarc}";
            var renewal = "0";

            try 
            {
                var res1 = await _httpClient.GetStringAsync(carcUrl);
                var match = Regex.Match(res1, @"var nRenewals=([0-9]+);");
                if (match.Success) renewal = match.Groups[1].Value;

                // 2. Fetch Cert
                var certUrl = $"{_url}/{page}?ReqID=CACert&ENC=b64&Renewal={renewal}";
                var response = await _httpClient.GetAsync(certUrl);
                
                if (response.Content.Headers.ContentType?.MediaType != expectedContentType)
                {
                    throw new Exception($"Unexpected Content Type: {response.Content.Headers.ContentType?.MediaType}");
                }

                return await response.Content.ReadAsStringAsync();
            }
            catch(Exception ex)
            {
                _logger.LogError(ex, "Error obtaining CA Cert");
                throw;
            }
        }
    }
}