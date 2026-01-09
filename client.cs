using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Adcs
{
    public sealed class NtlmCertsrv : IAdcsCertsrv, IDisposable
    {
        private readonly string _baseUrl; // e.g. https://adcs.example.com/certsrv
        private readonly string _username;
        private readonly string _password;
        private readonly HttpClient _http;

        // pages / content types
        private const string CertnewCer  = "certnew.cer";
        private const string CertnewP7b  = "certnew.p7b";
        private const string CertcarcAsp = "certcarc.asp";
        private const string CertfnshAsp = "certfnsh.asp";

        private const string CtPkix   = "application/pkix-cert";
        private const string CtPkcs7  = "application/x-pkcs7-certificates";
        private const string CtHtml   = "text/html";
        private const string CtUrlEnc = "application/x-www-form-urlencoded";

        private static readonly Regex RxDispositionMessage = new(@"Disposition message:[^\t]+\t\t([^\r\n]+)", RegexOptions.Compiled);
        private static readonly Regex RxLastStatus         = new(@"LastStatus:[^\t]+\t\t([^\r\n]+)", RegexOptions.Compiled);
        private static readonly Regex RxPendingMarker      = new(@".*Taken Under Submission*.", RegexOptions.Compiled | RegexOptions.Singleline);
        private static readonly Regex RxRejectedMarker     = new(@".*Denied by*.", RegexOptions.Compiled | RegexOptions.Singleline);

        private static readonly Regex RxReqIdFromCertnew   = new(@"certnew\.cer\?ReqID=([0-9]+)&", RegexOptions.Compiled);
        private static readonly Regex RxReqIdFromText      = new(@"Your Request Id is ([0-9]+)\.", RegexOptions.Compiled);
        private static readonly Regex RxDispositionQuoted  = new(@"The disposition message is ""([^""]+)", RegexOptions.Compiled);

        private static readonly Regex RxRenewal            = new(@"var nRenewals=([0-9]+);", RegexOptions.Compiled);

        private NtlmCertsrv(string baseUrl, string username, string password, HttpClient http)
        {
            _baseUrl  = baseUrl.TrimEnd('/');
            _username = username ?? string.Empty;
            _password = password ?? string.Empty;
            _http     = http;
        }

        public static async Task<NtlmCertsrv> CreateAsync(
            string baseUrl,
            string username,
            string password,
            X509Certificate2Collection? caRoots = null,
            bool verify = false,
            bool allowInsecure = false,
            CancellationToken ct = default)
        {
            var handler = new HttpClientHandler
            {
                Credentials = (!string.IsNullOrWhiteSpace(username) && !string.IsNullOrWhiteSpace(password))
                    ? new NetworkCredential(username, password)
                    : null,
                PreAuthenticate = true
            };

            // TLS validation options
            if (allowInsecure)
            {
                handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
            }
            else if (caRoots is { Count: > 0 })
            {
                // Approach A: validate server chain against provided CA roots (portable)
                handler.ServerCertificateCustomValidationCallback = (_, cert, chain, errors) =>
                {
                    if (cert is null) return false;

                    using var customChain = new X509Chain();
                    customChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    customChain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;

                    foreach (var root in caRoots)
                        customChain.ChainPolicy.ExtraStore.Add(root);

                    // Try to build normally; then verify that one of our roots appears in the chain.
                    var ok = customChain.Build(new X509Certificate2(cert));

                    if (!ok) return false;

                    foreach (var element in customChain.ChainElements)
                    {
                        foreach (var root in caRoots)
                        {
                            if (element.Certificate.Thumbprint?.Equals(root.Thumbprint, StringComparison.OrdinalIgnoreCase) == true)
                                return true;
                        }
                    }
                    return false;
                };

                // Approach B (preferred on modern .NET): CustomRootTrust
                // If you want this instead, tell me your target framework (net6/net8) and OS mix.
            }

            var http = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromSeconds(100)
            };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla");
            http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("*/*"));

            var client = new NtlmCertsrv(baseUrl, username, password, http);

            if (verify)
                await client.VerifyNtlmAsync(ct).ConfigureAwait(false);

            return client;
        }

        public void Dispose() => _http.Dispose();

        public async Task<bool> VerifyNtlmAsync(CancellationToken ct = default)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, _baseUrl);
            using var res = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            res.EnsureSuccessStatusCode();
            return true;
        }

        public async Task<(AdcsResponseStatus Status, string CertificateOrDescription, string RequestId)>
            GetExistingCertificateAsync(string requestId, CancellationToken ct = default)
        {
            var status = AdcsResponseStatus.Unknown;

            var url = $"{_baseUrl}/{CertnewCer}?ReqID={Uri.EscapeDataString(requestId)}&ENC=b64";
            using var req = new HttpRequestMessage(HttpMethod.Get, url);

            using var res = await _http.SendAsync(req, ct).ConfigureAwait(false);

            if (res.StatusCode != HttpStatusCode.OK)
            {
                var msg = $"ADCS Certsrv response status {(int)res.StatusCode} {res.ReasonPhrase}";
                throw new HttpRequestException(msg);
            }

            var contentType = res.Content.Headers.ContentType?.MediaType ?? string.Empty;

            if (string.Equals(contentType, CtPkix, StringComparison.OrdinalIgnoreCase))
            {
                var cert = await res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                return (AdcsResponseStatus.Ready, cert, requestId);
            }

            if (string.Equals(contentType, CtHtml, StringComparison.OrdinalIgnoreCase) ||
                contentType.StartsWith(CtHtml, StringComparison.OrdinalIgnoreCase))
            {
                var body = await res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

                var dispositionMessage = "unknown";
                Exception? parseError = null;

                var m = RxDispositionMessage.Match(body);
                if (m.Success && m.Groups.Count > 1)
                {
                    dispositionMessage = m.Groups[1].Value;

                    if (RxPendingMarker.IsMatch(body))
                        status = AdcsResponseStatus.Pending;
                    else if (RxRejectedMarker.IsMatch(body))
                        status = AdcsResponseStatus.Rejected;
                    else
                        status = AdcsResponseStatus.Errored;
                }
                else
                {
                    var disp = body;
                    parseError = new InvalidOperationException($"Disposition message unknown: {disp}");
                    status = AdcsResponseStatus.Unknown;
                }

                var lastStatus = "";
                var lm = RxLastStatus.Match(body);
                if (lm.Success && lm.Groups.Count > 1)
                    lastStatus = " " + lm.Groups[1].Value;

                return (status, dispositionMessage + lastStatus, requestId);
            }

            throw new InvalidOperationException($"Unexpected content type: {contentType}");
        }

        public async Task<(AdcsResponseStatus Status, string CertificateOrDescription, string RequestId)>
            RequestCertificateAsync(string csr, string template, CancellationToken ct = default)
        {
            var url = $"{_baseUrl}/{CertfnshAsp}";

            // Go used net/url.Values and application/x-www-form-urlencoded
            var form = new Dictionary<string, string>
            {
                ["Mode"]                = "newreq",
                ["CertRequest"]         = csr,
                ["CertAttrib"]          = "CertificateTemplate:" + template,
                ["FriendlyType"]        = "Saved-Request Certificate",
                ["TargetStoreFlags"]    = "0",
                ["SaveCert"]            = "yes",
                ["CertificateTemplate"] = template
            };

            using var content = new FormUrlEncodedContent(form);
            content.Headers.ContentType = new MediaTypeHeaderValue(CtUrlEnc);

            using var req = new HttpRequestMessage(HttpMethod.Post, url)
            {
                Content = content
            };

            using var res = await _http.SendAsync(req, ct).ConfigureAwait(false);

            var contentType = res.Content.Headers.ContentType?.MediaType ?? string.Empty;
            var body = await res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

            // If ADCS replies directly with pkix-cert, we’re done
            if (string.Equals(contentType, CtPkix, StringComparison.OrdinalIgnoreCase))
                return (AdcsResponseStatus.Ready, body, "none");

            // Otherwise parse HTML for request id and then poll existing
            var id = TryExtractRequestId(body);
            if (id is null)
            {
                var errText = TryExtractDispositionError(body) ?? "Unknown error occured";
                throw new InvalidOperationException(errText);
            }

            return await GetExistingCertificateAsync(id, ct).ConfigureAwait(false);
        }

        public async Task<string> GetCaCertificateAsync(CancellationToken ct = default)
            => await ObtainCaCertificateAsync(CertnewCer, CtPkix, ct).ConfigureAwait(false);

        public async Task<string> GetCaCertificateChainAsync(CancellationToken ct = default)
            => await ObtainCaCertificateAsync(CertnewP7b, CtPkcs7, ct).ConfigureAwait(false);

        private async Task<string> ObtainCaCertificateAsync(string certPage, string expectedContentType, CancellationToken ct)
        {
            // 1) find newest renewal number
            var infoUrl = $"{_baseUrl}/{CertcarcAsp}";
            using (var res1 = await _http.GetAsync(infoUrl, ct).ConfigureAwait(false))
            {
                res1.EnsureSuccessStatusCode();
                var body1 = await res1.Content.ReadAsStringAsync(ct).ConfigureAwait(false);

                var renewal = "0";
                var m = RxRenewal.Match(body1);
                if (m.Success && m.Groups.Count > 1)
                    renewal = m.Groups[1].Value;

                // 2) fetch CA cert (newest renewal number)
                var caUrl = $"{_baseUrl}/{certPage}?ReqID=CACert&ENC=b64&Renewal={Uri.EscapeDataString(renewal)}";
                using var res2 = await _http.GetAsync(caUrl, ct).ConfigureAwait(false);
                res2.EnsureSuccessStatusCode();

                var ct2 = res2.Content.Headers.ContentType?.MediaType ?? string.Empty;
                if (!string.Equals(ct2, expectedContentType, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException($"Unexpected content type {ct2}");

                return await res2.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            }
        }

        private static string? TryExtractRequestId(string html)
        {
            var m1 = RxReqIdFromCertnew.Match(html);
            if (m1.Success && m1.Groups.Count > 1)
                return m1.Groups[1].Value;

            var m2 = RxReqIdFromText.Match(html);
            if (m2.Success && m2.Groups.Count > 1)
                return m2.Groups[1].Value;

            return null;
        }

        private static string? TryExtractDispositionError(string html)
        {
            var m = RxDispositionQuoted.Match(html);
            if (m.Success && m.Groups.Count > 1)
                return m.Groups[1].Value;

            return null;
        }
    }
}
