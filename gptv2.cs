// ============================================================================
// ADCS Certsrv v2 Scaffolding (Windows Server-focused, NTLM/Negotiate)
// ----------------------------------------------------------------------------
// Goals:
//  - Talk to classic ADCS web enrollment endpoints under /certsrv:
//      * POST  certfnsh.asp  (submit CSR + template)
//      * GET   certnew.cer   (poll/obtain issued cert by ReqID)
//      * GET   certcarc.asp  (discover latest renewal #)
//      * GET   certnew.cer?ReqID=CACert...  (CA cert / chain)
//  - Keep the logic close to the original Go implementation (regex parsing).
//  - Drop Kubernetes/operator logic entirely.
//  - Provide clean, testable separations:
//      * Options/config
//      * Transport + parsing (NtlmCertsrv)
//      * Typed results + statuses
//
// Notes:
//  - This scaffolding is designed for Windows Server and typically relies on
//    Integrated Auth (Negotiate/NTLM) via HttpClientHandler.Credentials.
//  - If your ADCS requires Basic auth, set UseBasicAuthHeader=true (rare).
//  - TLS trust:
//      * Default: system trust store.
//      * Optional: allow insecure (dev only).
//      * Optional: validate server chain against provided CA roots (PEM).
//
// Target: .NET 6+ (works on .NET 8 as well).
// ============================================================================

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Adcs.CertsrvV2
{
    // ------------------------------------------------------------------------
    // Status returned by ADCS certsrv pages (maps to your Go enum).
    // ------------------------------------------------------------------------
    public enum AdcsResponseStatus
    {
        Unknown  = 0,
        Pending  = 1,
        Ready    = 2,
        Errored  = 3,
        Rejected = 4
    }

    // ------------------------------------------------------------------------
    // Strong result type (instead of tuples + error strings).
    // - "Payload" is either:
    //      * Ready: certificate body (base64 if ENC=b64) or binary-as-string
    //      * Pending/Rejected/Errored: human-friendly disposition/status text
    // - "RequestId" is ReqID when known.
    // ------------------------------------------------------------------------
    public sealed record AdcsResult(
        AdcsResponseStatus Status,
        string Payload,
        string RequestId
    );

    // ------------------------------------------------------------------------
    // Client interface: transport + ADCS semantics.
    // ------------------------------------------------------------------------
    public interface IAdcsCertsrv
    {
        Task<AdcsResult> RequestCertificateAsync(string csr, string template, CancellationToken ct = default);
        Task<AdcsResult> GetExistingCertificateAsync(string requestId, CancellationToken ct = default);
        Task<string> GetCaCertificateAsync(CancellationToken ct = default);
        Task<string> GetCaCertificateChainAsync(CancellationToken ct = default);
    }

    // ------------------------------------------------------------------------
    // Options/config for the certsrv client.
    // BaseUrl examples:
    //   https://adcs01.contoso.com/certsrv
    //   https://pki.contoso.com/certsrv   (reverse proxy ok)
    // ------------------------------------------------------------------------
    public sealed class AdcsCertsrvOptions
    {
        public required Uri BaseUrl { get; init; }

        // Authentication:
        //  - If null => use DefaultNetworkCredentials (Windows integrated)
        //  - If set  => use explicit credential (domain\user recommended)
        public NetworkCredential? Credential { get; init; }

        // Rare: enable if ADCS is set to accept Basic and you must force it.
        public bool UseBasicAuthHeader { get; init; } = false;

        // TLS behavior:
        //  - false (default): normal TLS validation using OS trust
        //  - true: accept any server cert (dev only)
        public bool AllowInsecureTls { get; init; } = false;

        // Optional: if you want to pin trust to specific CA roots supplied
        // as PEM. If provided, we'll validate the server chain against these roots.
        public string? TrustedServerRootsPem { get; init; }

        // Typical ADCS timeouts can be slow under load.
        public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(100);

        // User agent: some ADCS pages behave differently without one.
        public string UserAgent { get; init; } = "Mozilla";
    }

    // ------------------------------------------------------------------------
    // Implementation: certsrv over HTTP with NTLM/Negotiate on Windows.
    // ------------------------------------------------------------------------
    public sealed class NtlmCertsrv : IAdcsCertsrv, IDisposable
    {
        private readonly AdcsCertsrvOptions _opt;
        private readonly ILogger _log;
        private readonly HttpClient _http;

        // Endpoint constants (match Go)
        private const string CertnewCer  = "certnew.cer";
        private const string CertnewP7b  = "certnew.p7b";
        private const string CertcarcAsp = "certcarc.asp";
        private const string CertfnshAsp = "certfnsh.asp";

        // Content types (match Go expectations)
        private const string CtPkix   = "application/pkix-cert";
        private const string CtPkcs7  = "application/x-pkcs7-certificates";
        private const string CtHtml   = "text/html";
        private const string CtUrlEnc = "application/x-www-form-urlencoded";

        // Regex parsing (ported from Go)
        private static readonly Regex RxDispositionMessage = new(
            @"Disposition message:[^\t]+\t\t([^\r\n]+)",
            RegexOptions.Compiled);

        private static readonly Regex RxLastStatus = new(
            @"LastStatus:[^\t]+\t\t([^\r\n]+)",
            RegexOptions.Compiled);

        private static readonly Regex RxPendingMarker = new(
            @".*Taken Under Submission*.",
            RegexOptions.Compiled | RegexOptions.Singleline);

        private static readonly Regex RxRejectedMarker = new(
            @".*Denied by*.",
            RegexOptions.Compiled | RegexOptions.Singleline);

        private static readonly Regex RxReqIdFromCertnew = new(
            @"certnew\.cer\?ReqID=([0-9]+)&",
            RegexOptions.Compiled);

        private static readonly Regex RxReqIdFromText = new(
            @"Your Request Id is ([0-9]+)\.",
            RegexOptions.Compiled);

        private static readonly Regex RxDispositionQuoted = new(
            @"The disposition message is ""([^""]+)",
            RegexOptions.Compiled);

        private static readonly Regex RxRenewal = new(
            @"var nRenewals=([0-9]+);",
            RegexOptions.Compiled);

        public NtlmCertsrv(AdcsCertsrvOptions options, ILogger logger)
        {
            _opt = options ?? throw new ArgumentNullException(nameof(options));
            _log = logger ?? throw new ArgumentNullException(nameof(logger));

            var handler = CreateHandler(options, logger);

            _http = new HttpClient(handler)
            {
                Timeout = options.Timeout
            };

            _http.DefaultRequestHeaders.UserAgent.ParseAdd(options.UserAgent);
            _http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("*/*"));
        }

        public void Dispose() => _http.Dispose();

        // --------------------------------------------------------------------
        // Public API
        // --------------------------------------------------------------------

        /// <summary>
        /// Submits a CSR using certfnsh.asp and returns:
        ///   - Ready: certificate body (if issued immediately)
        ///   - Pending/Rejected/Errored: disposition + last status
        /// Then (if needed) calls GetExistingCertificateAsync using extracted ReqID.
        /// </summary>
        public async Task<AdcsResult> RequestCertificateAsync(string csr, string template, CancellationToken ct = default)
        {
            if (string.IsNullOrWhiteSpace(csr)) throw new ArgumentException("CSR must be provided.", nameof(csr));
            if (string.IsNullOrWhiteSpace(template)) throw new ArgumentException("Template must be provided.", nameof(template));

            var url = Combine(_opt.BaseUrl, CertfnshAsp);

            // Matches Go form keys (important for compatibility with classic certsrv)
            var form = new Dictionary<string, string>
            {
                ["Mode"]                = "newreq",
                ["CertRequest"]         = csr,
                ["CertAttrib"]          = "CertificateTemplate:" + template,
                ["FriendlyType"]        = "Saved-Request Certificate",
                ["TargetStoreFlags"]    = "0",
                ["SaveCert"]            = "yes",
                ["CertificateTemplate"] = template,
            };

            using var content = new FormUrlEncodedContent(form);
            content.Headers.ContentType = new MediaTypeHeaderValue(CtUrlEnc);

            using var req = new HttpRequestMessage(HttpMethod.Post, url)
            {
                Content = content
            };
            ApplyBasicAuthIfRequested(req);

            _log.LogInformation("Submitting ADCS request to {Url} (template={Template})", url, template);

            using var res = await _http.SendAsync(req, ct).ConfigureAwait(false);
            var mediaType = res.Content.Headers.ContentType?.MediaType ?? "";

            var body = await res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

            // If ADCS returns pkix-cert immediately, we're done.
            if (res.IsSuccessStatusCode && mediaType.Equals(CtPkix, StringComparison.OrdinalIgnoreCase))
            {
                _log.LogInformation("ADCS responded with immediate certificate (content-type={ContentType})", mediaType);
                return new AdcsResult(AdcsResponseStatus.Ready, body, "none");
            }

            // Otherwise parse the HTML response for the request ID.
            if (!res.IsSuccessStatusCode)
            {
                // Keep body snippet for troubleshooting.
                throw new HttpRequestException(
                    $"ADCS request failed: {(int)res.StatusCode} {res.ReasonPhrase}. Body: {Truncate(body, 400)}");
            }

            var id = TryExtractRequestId(body);
            if (id is null)
            {
                // Attempt to extract a human-friendly error.
                var errText = TryExtractDispositionError(body) ?? "Unknown error occurred (could not extract ReqID).";
                throw new InvalidOperationException($"{errText}. Body: {Truncate(body, 400)}");
            }

            // Poll the request to determine Ready/Pending/Rejected/etc.
            return await GetExistingCertificateAsync(id, ct).ConfigureAwait(false);
        }

        /// <summary>
        /// Polls certnew.cer?ReqID=...&ENC=b64 and returns:
        ///   - Ready: certificate body (base64, because ENC=b64)
        ///   - Pending/Rejected/Errored: disposition + last status (parsed from HTML)
        /// </summary>
        public async Task<AdcsResult> GetExistingCertificateAsync(string requestId, CancellationToken ct = default)
        {
            if (string.IsNullOrWhiteSpace(requestId)) throw new ArgumentException("ReqID must be provided.", nameof(requestId));

            var url = Combine(_opt.BaseUrl, $"{CertnewCer}?ReqID={Uri.EscapeDataString(requestId)}&ENC=b64");

            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            ApplyBasicAuthIfRequested(req);

            _log.LogDebug("Polling ADCS request {ReqId} via {Url}", requestId, url);

            using var res = await _http.SendAsync(req, ct).ConfigureAwait(false);
            var mediaType = res.Content.Headers.ContentType?.MediaType ?? "";

            if (!res.IsSuccessStatusCode)
            {
                var body = await res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                throw new HttpRequestException(
                    $"ADCS poll failed: {(int)res.StatusCode} {res.ReasonPhrase}. Body: {Truncate(body, 400)}");
            }

            // Issued certificate
            if (mediaType.Equals(CtPkix, StringComparison.OrdinalIgnoreCase))
            {
                var cert = await res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                return new AdcsResult(AdcsResponseStatus.Ready, cert, requestId);
            }

            // HTML => pending/denied/error page
            if (mediaType.Equals(CtHtml, StringComparison.OrdinalIgnoreCase) ||
                mediaType.StartsWith(CtHtml, StringComparison.OrdinalIgnoreCase))
            {
                var body = await res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                return ParseHtmlDisposition(body, requestId);
            }

            // Unexpected response type
            var unexpected = await res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            throw new InvalidOperationException(
                $"Unexpected content type '{mediaType}' polling ReqID={requestId}. Body: {Truncate(unexpected, 400)}");
        }

        /// <summary>
        /// Returns the issuing CA certificate (pkix-cert) as returned by certsrv (ENC=b64).
        /// </summary>
        public Task<string> GetCaCertificateAsync(CancellationToken ct = default)
            => ObtainCaCertificateAsync(CertnewCer, CtPkix, ct);

        /// <summary>
        /// Returns the issuing CA chain (p7b) as returned by certsrv (ENC=b64).
        /// </summary>
        public Task<string> GetCaCertificateChainAsync(CancellationToken ct = default)
            => ObtainCaCertificateAsync(CertnewP7b, CtPkcs7, ct);

        // --------------------------------------------------------------------
        // Internals
        // --------------------------------------------------------------------

        private async Task<string> ObtainCaCertificateAsync(string certPage, string expectedMediaType, CancellationToken ct)
        {
            // 1) Discover latest renewal number from certcarc.asp
            var infoUrl = Combine(_opt.BaseUrl, CertcarcAsp);

            using (var req1 = new HttpRequestMessage(HttpMethod.Get, infoUrl))
            {
                ApplyBasicAuthIfRequested(req1);

                using var res1 = await _http.SendAsync(req1, ct).ConfigureAwait(false);
                var body1 = await res1.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

                if (!res1.IsSuccessStatusCode)
                    throw new HttpRequestException(
                        $"Failed to query CA renewal: {(int)res1.StatusCode} {res1.ReasonPhrase}. Body: {Truncate(body1, 400)}");

                var renewal = "0";
                var m = RxRenewal.Match(body1);
                if (m.Success && m.Groups.Count > 1)
                    renewal = m.Groups[1].Value;
                else
                    _log.LogWarning("Renewal not found in certcarc.asp response; using '0'.");

                // 2) Download CA cert/chain using newest renewal
                var caUrl = Combine(_opt.BaseUrl, $"{certPage}?ReqID=CACert&ENC=b64&Renewal={Uri.EscapeDataString(renewal)}");

                using var req2 = new HttpRequestMessage(HttpMethod.Get, caUrl);
                ApplyBasicAuthIfRequested(req2);

                using var res2 = await _http.SendAsync(req2, ct).ConfigureAwait(false);
                var body2 = await res2.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

                if (!res2.IsSuccessStatusCode)
                    throw new HttpRequestException(
                        $"Failed to download CA ({certPage}): {(int)res2.StatusCode} {res2.ReasonPhrase}. Body: {Truncate(body2, 400)}");

                var mediaType = res2.Content.Headers.ContentType?.MediaType ?? "";
                if (!mediaType.Equals(expectedMediaType, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException(
                        $"Unexpected CA content type '{mediaType}', expected '{expectedMediaType}'. Body: {Truncate(body2, 400)}");

                return body2;
            }
        }

        private static AdcsResult ParseHtmlDisposition(string body, string requestId)
        {
            var dispositionMessage = "unknown";
            var status = AdcsResponseStatus.Unknown;

            var dm = RxDispositionMessage.Match(body);
            if (dm.Success && dm.Groups.Count > 1)
            {
                dispositionMessage = dm.Groups[1].Value;

                if (RxPendingMarker.IsMatch(body))
                    status = AdcsResponseStatus.Pending;
                else if (RxRejectedMarker.IsMatch(body))
                    status = AdcsResponseStatus.Rejected;
                else
                    status = AdcsResponseStatus.Errored;
            }
            else
            {
                // If the page is not formatted as expected, keep it discoverable.
                dispositionMessage = "Disposition message unknown";
                status = AdcsResponseStatus.Unknown;
            }

            var lastStatusMessage = "";
            var ls = RxLastStatus.Match(body);
            if (ls.Success && ls.Groups.Count > 1)
                lastStatusMessage = " " + ls.Groups[1].Value;

            return new AdcsResult(status, dispositionMessage + lastStatusMessage, requestId);
        }

        private static string? TryExtractRequestId(string html)
        {
            var m1 = RxReqIdFromCertnew.Match(html);
            if (m1.Success && m1.Groups.Count > 1) return m1.Groups[1].Value;

            var m2 = RxReqIdFromText.Match(html);
            if (m2.Success && m2.Groups.Count > 1) return m2.Groups[1].Value;

            return null;
        }

        private static string? TryExtractDispositionError(string html)
        {
            var m = RxDispositionQuoted.Match(html);
            if (m.Success && m.Groups.Count > 1) return m.Groups[1].Value;

            return null;
        }

        private void ApplyBasicAuthIfRequested(HttpRequestMessage req)
        {
            if (!_opt.UseBasicAuthHeader) return;

            // Only if explicitly requested (not typical for ADCS+Windows).
            var cred = _opt.Credential;
            if (cred is null) return;

            var raw = $"{cred.UserName}:{cred.Password}";
            var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(raw));
            req.Headers.Authorization = new AuthenticationHeaderValue("Basic", b64);
        }

        private static Uri Combine(Uri baseUrl, string relativeOrQuery)
        {
            // baseUrl is expected to end with /certsrv (no trailing slash required).
            var baseStr = baseUrl.AbsoluteUri.TrimEnd('/');
            return new Uri($"{baseStr}/{relativeOrQuery.TrimStart('/')}");
        }

        private static string Truncate(string s, int max)
            => s.Length <= max ? s : s.Substring(0, max) + "…";

        private static HttpClientHandler CreateHandler(AdcsCertsrvOptions opt, ILogger log)
        {
            var handler = new HttpClientHandler
            {
                // Default: Windows integrated authentication.
                Credentials = opt.Credential ?? CredentialCache.DefaultNetworkCredentials,
                PreAuthenticate = true
            };

            if (opt.AllowInsecureTls)
            {
                log.LogWarning("AllowInsecureTls=true: server certificate validation is DISABLED (dev only).");
                handler.ServerCertificateCustomValidationCallback =
                    HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
                return handler;
            }

            // Optional: validate server chain against custom roots from PEM.
            if (!string.IsNullOrWhiteSpace(opt.TrustedServerRootsPem))
            {
                var roots = PemToCertificates(opt.TrustedServerRootsPem!);
                if (roots.Count == 0)
                {
                    log.LogWarning("TrustedServerRootsPem provided, but no certificates were parsed. Falling back to OS trust.");
                    return handler;
                }

                handler.ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
                {
                    if (cert is null) return false;

                    using var chain = new X509Chain();
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;

                    foreach (var r in roots)
                        chain.ChainPolicy.ExtraStore.Add(r);

                    // Build chain and then require at least one of the supplied roots to appear.
                    var ok = chain.Build(new X509Certificate2(cert));
                    if (!ok) return false;

                    foreach (var element in chain.ChainElements)
                    {
                        foreach (var r in roots)
                        {
                            if (string.Equals(element.Certificate.Thumbprint, r.Thumbprint, StringComparison.OrdinalIgnoreCase))
                                return true;
                        }
                    }
                    return false;
                };

                log.LogInformation("Custom server root trust enabled (roots={Count}).", roots.Count);
            }

            return handler;
        }

        private static List<X509Certificate2> PemToCertificates(string pem)
        {
            // Minimal PEM parser for certificate blocks.
            // If you have a standard PEM bundle, this will extract each cert.
            const string begin = "-----BEGIN CERTIFICATE-----";
            const string end = "-----END CERTIFICATE-----";

            var list = new List<X509Certificate2>();
            int idx = 0;

            while (true)
            {
                var b = pem.IndexOf(begin, idx, StringComparison.Ordinal);
                if (b < 0) break;

                var e = pem.IndexOf(end, b, StringComparison.Ordinal);
                if (e < 0) break;

                var base64 = pem.Substring(b + begin.Length, e - (b + begin.Length));
                base64 = base64.Replace("\r", "").Replace("\n", "").Trim();

                try
                {
                    var raw = Convert.FromBase64String(base64);
                    list.Add(new X509Certificate2(raw));
                }
                catch
                {
                    // Ignore parse failures; caller will see zero count.
                }

                idx = e + end.Length;
            }

            return list;
        }
    }

    // ------------------------------------------------------------------------
    // Optional: a tiny “workflow” helper you can build on later.
    // This is NOT Kubernetes logic—just a state machine like your Go Issuer.
    // ------------------------------------------------------------------------
    public enum RequestState
    {
        Unknown = 0,
        Pending,
        Ready,
        Errored,
        Rejected
    }

    public sealed class AdcsRequestState
    {
        public string RequestId { get; set; } = "";
        public RequestState State { get; set; } = RequestState.Unknown;
        public string Reason { get; set; } = "";
    }

    public sealed class AdcsIssuer
    {
        private readonly IAdcsCertsrv _certsrv;
        private readonly ILogger _log;

        public AdcsIssuer(IAdcsCertsrv certsrv, ILogger log)
        {
            _certsrv = certsrv;
            _log = log;
        }

        /// <summary>
        /// Submits or polls a request depending on state.
        /// - If state == Pending and RequestId is set => poll certnew.cer
        /// - Else => submit new request via certfnsh.asp
        ///
        /// Returns:
        ///  - issuedCertBase64 (ENC=b64) if Ready, else null
        ///  - caChainBase64 always (if you want to cache, do it above this layer)
        /// </summary>
        public async Task<(string? IssuedCertBase64, string CaChainBase64)> IssueOrPollAsync(
            string csr,
            string template,
            AdcsRequestState state,
            CancellationToken ct = default)
        {
            if (state is null) throw new ArgumentNullException(nameof(state));

            AdcsResult res;

            if (state.State == RequestState.Pending)
            {
                if (string.IsNullOrWhiteSpace(state.RequestId))
                    throw new InvalidOperationException("Pending state requires RequestId.");

                _log.LogInformation("Polling existing ADCS request {ReqId}.", state.RequestId);
                res = await _certsrv.GetExistingCertificateAsync(state.RequestId, ct).ConfigureAwait(false);
            }
            else if (state.State == RequestState.Unknown)
            {
                _log.LogInformation("Submitting new ADCS request (template={Template}).", template);
                res = await _certsrv.RequestCertificateAsync(csr, template, ct).ConfigureAwait(false);
            }
            else
            {
                // Final state: no-op
                _log.LogInformation("Request in final state {State}; skipping ADCS call.", state.State);
                var caFinal = await _certsrv.GetCaCertificateChainAsync(ct).ConfigureAwait(false);
                return (null, caFinal);
            }

            // Update state based on ADCS response
            state.RequestId = res.RequestId;
            state.Reason = res.Payload;

            switch (res.Status)
            {
                case AdcsResponseStatus.Pending:
                    state.State = RequestState.Pending;
                    return (null, await _certsrv.GetCaCertificateChainAsync(ct).ConfigureAwait(false));

                case AdcsResponseStatus.Ready:
                    state.State = RequestState.Ready;
                    return (res.Payload, await _certsrv.GetCaCertificateChainAsync(ct).ConfigureAwait(false));

                case AdcsResponseStatus.Rejected:
                    state.State = RequestState.Rejected;
                    return (null, await _certsrv.GetCaCertificateChainAsync(ct).ConfigureAwait(false));

                case AdcsResponseStatus.Errored:
                default:
                    state.State = RequestState.Errored;
                    return (null, await _certsrv.GetCaCertificateChainAsync(ct).ConfigureAwait(false));
            }
        }
    }
}

// ============================================================================
// Example usage (Windows Server console / service code)
// ----------------------------------------------------------------------------
// - This shows how you’d wire the client + issuer and submit/poll.
// - Note: CSR string must match what certsrv expects (same as your Go).
// ============================================================================

/*
using Adcs.CertsrvV2;
using Microsoft.Extensions.Logging;

class Program
{
    static async Task Main()
    {
        using var loggerFactory = LoggerFactory.Create(b => b.AddConsole());
        var log = loggerFactory.CreateLogger("adcs");

        var opt = new AdcsCertsrvOptions
        {
            BaseUrl = new Uri("https://adcs01.contoso.com/certsrv"),
            // If omitted: uses the Windows identity of the process (recommended on Windows Server)
            Credential = null,

            // Or explicit:
            // Credential = new NetworkCredential(@"CONTOSO\svc-adcs-client", "password"),
            // UseBasicAuthHeader = false,

            AllowInsecureTls = false,
            // TrustedServerRootsPem = File.ReadAllText("trusted_roots.pem"),
        };

        using var certsrv = new NtlmCertsrv(opt, log);
        var issuer = new AdcsIssuer(certsrv, log);

        // CSR: same content you used in Go (often PEM body or base64 per certsrv expectations)
        var csr = File.ReadAllText("request.csr"); // e.g., base64/PEM content used in your integration
        var template = "BasicSSLWebServer";

        var state = new AdcsRequestState();

        // Submit:
        var (issued, caChain) = await issuer.IssueOrPollAsync(csr, template, state);

        if (state.State == RequestState.Pending)
        {
            Console.WriteLine($"Pending. ReqID={state.RequestId}. Reason={state.Reason}");
            // Later: call IssueOrPollAsync again with the same state.
        }
        else if (state.State == RequestState.Ready)
        {
            Console.WriteLine("Issued! cert(base64)=" + issued);
            Console.WriteLine("CA chain(base64)=" + caChain);
        }
        else
        {
            Console.WriteLine($"Final state={state.State}. Reason={state.Reason}");
        }
    }
}
*/