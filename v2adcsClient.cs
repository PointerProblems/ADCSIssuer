using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace AdcsV2
{
    public interface IAdcsClient
    {
        Task<(RequestState State, string MsgOrCert, string AdcsId)> SubmitRequestAsync(string csr, string template, CancellationToken ct);
        Task<(RequestState State, string MsgOrCert, string AdcsId)> CheckStatusAsync(string adcsId, CancellationToken ct);
        Task<string> GetCaChainAsync(CancellationToken ct);
    }

    public class AdcsClient : IAdcsClient, IDisposable
    {
        private readonly HttpClient _http;
        private readonly string _baseUrl;

        // --- Constants for ADCS ASP Pages ---
        private const string PageSubmit = "certfnsh.asp"; // Submits the CSR
        private const string PageRetrieve = "certnew.cer"; // Retrieves Cert or Status HTML
        private const string PageChain = "certnew.p7b"; // Retrieves CA Chain
        private const string PageInfo = "certcarc.asp"; // Used to find renewal number

        // --- Regex Patterns (Critical for Screen Scraping) ---
        // Extract Request ID from the immediate response of certfnsh.asp
        private static readonly Regex RxReqIdFromUrl = new(@"certnew\.cer\?ReqID=([0-9]+)&", RegexOptions.Compiled);
        private static readonly Regex RxReqIdFromText = new(@"Your Request Id is ([0-9]+)\.", RegexOptions.Compiled);
        
        // Parse the HTML Status page (certnew.cer?ReqID=...)
        private static readonly Regex RxDisposition = new(@"Disposition message:[^\t]+\t\t([^\r\n]+)", RegexOptions.Compiled);
        private static readonly Regex RxPending = new(@".*Taken Under Submission*.", RegexOptions.Compiled | RegexOptions.Singleline);
        private static readonly Regex RxRejected = new(@".*Denied by*.", RegexOptions.Compiled | RegexOptions.Singleline);
        private static readonly Regex RxRenewal = new(@"var nRenewals=([0-9]+);", RegexOptions.Compiled);

        public AdcsClient(AdcsConfig config)
        {
            _baseUrl = config.BaseUrl.TrimEnd('/');
            
            var handler = new HttpClientHandler
            {
                PreAuthenticate = true,
                UseDefaultCredentials = false,
                Credentials = new NetworkCredential(config.Username, config.Password)
            };

            if (config.AllowInsecureSsl)
            {
                handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
            }

            _http = new HttpClient(handler);
            _http.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
        }

        // 1. SUBMISSION LOGIC (certfnsh.asp)
        public async Task<(RequestState State, string MsgOrCert, string AdcsId)> SubmitRequestAsync(string csr, string template, CancellationToken ct)
        {
            var url = $"{_baseUrl}/{PageSubmit}";

            // Form data mimics a browser submission
            var form = new Dictionary<string, string>
            {
                ["Mode"] = "newreq",
                ["CertRequest"] = csr,
                ["CertAttrib"] = "CertificateTemplate:" + template,
                ["FriendlyType"] = "Saved-Request Certificate",
                ["SaveCert"] = "yes",
                ["CertificateTemplate"] = template
            };

            using var content = new FormUrlEncodedContent(form);
            using var res = await _http.PostAsync(url, content, ct);
            var body = await res.Content.ReadAsStringAsync(ct);

            // Case A: Immediate Success (Auto-issue)
            // ADCS returns the binary cert directly with content-type "application/pkix-cert"
            if (res.Content.Headers.ContentType?.MediaType == "application/pkix-cert")
            {
                return (RequestState.Ready, body, "0"); // ID 0 or unknown for auto-issue
            }

            // Case B: Pending or Manual Approval
            // We must scrape the HTML response to find the "Request ID"
            string adcsId = ExtractRequestId(body);
            if (string.IsNullOrEmpty(adcsId))
            {
                return (RequestState.Errored, "Could not extract Request ID from ADCS response.", null);
            }

            // Immediately check the status of this new ID
            return await CheckStatusAsync(adcsId, ct);
        }

        // 2. RETRIEVAL LOGIC (certnew.cer)
        public async Task<(RequestState State, string MsgOrCert, string AdcsId)> CheckStatusAsync(string adcsId, CancellationToken ct)
        {
            // We request the cert page. 
            // If it's ready, we get binary. 
            // If it's pending/rejected, we get HTML.
            var url = $"{_baseUrl}/{PageRetrieve}?ReqID={adcsId}&ENC=b64";
            
            using var res = await _http.GetAsync(url, ct);
            var mediaType = res.Content.Headers.ContentType?.MediaType;

            // Success: Binary Certificate
            if (mediaType == "application/pkix-cert")
            {
                var certContent = await res.Content.ReadAsStringAsync(ct);
                return (RequestState.Ready, certContent, adcsId);
            }

            // Status Page: HTML scraping required
            var html = await res.Content.ReadAsStringAsync(ct);
            var msgMatch = RxDisposition.Match(html);
            string message = msgMatch.Success ? msgMatch.Groups[1].Value : "Unknown Status";

            if (RxPending.IsMatch(html))
            {
                return (RequestState.Pending, message, adcsId);
            }
            if (RxRejected.IsMatch(html))
            {
                return (RequestState.Rejected, message, adcsId);
            }

            return (RequestState.Errored, $"Unknown HTML response: {message}", adcsId);
        }

        // 3. CA CHAIN LOGIC
        public async Task<string> GetCaChainAsync(CancellationToken ct)
        {
            // First, find the current renewal number (internal ADCS counter)
            var infoUrl = $"{_baseUrl}/{PageInfo}";
            var infoBody = await _http.GetStringAsync(infoUrl, ct);
            
            string renewal = "0";
            var match = RxRenewal.Match(infoBody);
            if (match.Success) renewal = match.Groups[1].Value;

            // Fetch the chain using the specific renewal index
            var chainUrl = $"{_baseUrl}/{PageChain}?ReqID=CACert&ENC=b64&Renewal={renewal}";
            return await _http.GetStringAsync(chainUrl, ct);
        }

        private string ExtractRequestId(string html)
        {
            var m1 = RxReqIdFromUrl.Match(html);
            if (m1.Success) return m1.Groups[1].Value;

            var m2 = RxReqIdFromText.Match(html);
            if (m2.Success) return m2.Groups[1].Value;

            return null;
        }

        public void Dispose() => _http?.Dispose();
    }
}