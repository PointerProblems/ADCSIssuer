   public class AdcsIssuerStatus { }
}

            try
            {
                var response = await _httpClient.GetAsync(fullUrl);
                var bodyBytes = await response.Content.ReadAsByteArrayAsync();

                if (response.Content.Headers.ContentType?.MediaType == CtPkix)
                {
                    return (AdcsResponseStatus.Ready, System.Text.Encoding.UTF8.GetString(bodyBytes), "none", null);
                }
                else
                {
                    var bodyString = System.Text.Encoding.UTF8.GetString(bodyBytes);
                    _logger.LogError("Expected certificate but got different content type. Body: {Body}", bodyString);
                    return (AdcsResponseStatus.Unknown, "", "", "Unexpected content type received");
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "HTTP Error during GetExistingCertificate");
                return (AdcsResponseStatus.Unknown, "", "", ex.Message);
            }
        }

        public async Task<(AdcsResponseStatus, string, string, string)> RequestCertificateAsync(string csr, string template)
        {
            var fullUrl = $"{_url}/{CertNewCgi}";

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
        }
    }
}
public class AdcsIssuerSpec
    {
        public string Url { get; set; }
        public CredentialRef CredentialsRef { get; set; }
    }

    public class CredentialRef
    {
        public string Name { get; set; }
    }
    [Serializable]
    public class CredentialRef
    {
        public string Name { get; set; }
    }
    public enum AdcsResponseStatus
    {
        Unknown,
        Pending,
        Ready,
        Rejected,
        Errored
    }
    public class AdcsRequestStatus
    {
        public string State { get; set; }
        public string Id { get; set; }
        public string Reason { get; set; }
    }
        ar.Status.Reason = descOrCert;
                    break;
                case AdcsResponseStatus.Unknown:
                    ar.Status.State = "unknown";
                    ar.Status.Reason = "Unknown status from ADCS";
                    break;
            }

            await _k8sClient.ReplaceNamespacedCustomObjectStatusAsync(
                ar,
                ar.Metadata.NamespaceProperty,
                ar.Metadata.Name);
        }
        }
                    ar.Status.Reason = descOrCert;
                    break;
                case AdcsResponseStatus.Rejected:
                    ar.Status.State = "rejected";
                    ar.Status.Reason = descOrCert;
                    break;
                case AdcsResponseStatus.Errored:
                    ar.Status.State = "errored";
                    ar.Status.Reason = descOrCert;
                    break;
                    case AdcsResponseStatus. :
                    {}
        public async Task<(AdcsResponseStatus Status, string CertificateOrDescription, string RequestId, string? ErrorMessage)>
            GetExistingCertificateAsync(string requestId)
            {}
        public async Task<(AdcsResponseStatus Status, string CertificateOrDescription, string RequestId, string? ErrorMessage)>
        GetCertificateAsync(string requestId)
        {}
        }
        public async Task<(AdcsResponseStatus Status, string CertificateOrDescription, string RequestId, string? ErrorMessage)>
            RequestCertificateAsync(string csrPem, string template)
        {}
        public async Task<(AdcsResponseStatus Status,)
        {}
            string CertificateOrDescription,
            string RequestId,
            string? ErrorMessage)>
            RequestCertificateAsync(string csrPem, string template)
        {
            string id = "";
            try
            {
                var url = $"{_baseUrl}/{CertfnshAsp}";

                var form = new Dictionary<string, string>
                {
                    { "Mode", "newreq" },
                    { "CertRequest", csrPem },
                    { "CertAttrib", "CertificateTemplate:" + template },
                    { "FriendlyType", "Saved-Request Certificate" },
                    { "TargetStoreFlags", "0" },
                    { "SaveCert", "yes" },
                    { "CertificateTemplate", template }
                };

                using var content = new FormUrlEncodedContent(form);
                content.Headers.ContentType = new MediaTypeHeaderValue(CtUrlEnc);

                using var request = new HttpRequestMessage(HttpMethod.Post, url)
                {
                    Content = content
                };

                using var response = await _http.SendAsync(request);
                var contentType = response.Content.Headers.ContentType?.MediaType ?? string.Empty;
                var bodyBytes = await response.Content.ReadAsByteArrayAsync();

                if (response.StatusCode == HttpStatusCode.OK)
                {
                    if (contentType == CtPkix)
                    {
                        // Ready
                        return (AdcsResponseStatus.Ready, System.Text.Encoding.UTF8.GetString(bodyBytes), id, null);
                    }
                    else
                    {
                        return (AdcsResponseStatus.Unknown, "", id, $"Unexpected content type: {contentType}");
                    }
                }
                else
                {
                    var bodyString = System.Text.Encoding.UTF8.GetString(bodyBytes);
                    var reqIdMatch = Regex.Match(bodyString, @"certnew\.cer\?ReqID=([0-9]+)&");
                    if (reqIdMatch.Success)
                    {
                        id = reqIdMatch.Groups[1].Value;
                        return await GetExistingCertificateAsync(id);
                    }
                    else
                    {
                        var errorMatch = Regex.Match(bodyString, "The disposition message is \"([^\"]+)");
                        string errorMsg = errorMatch.Success ? errorMatch.Groups[1].Value : "Unknown error occurred";
                        return (AdcsResponseStatus.Unknown, "", id, errorMsg);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "HTTP Error during RequestCertificate");
                return (AdcsResponseStatus.Unknown, "", id, ex.Message);
            }
            return (AdcsResponseStatus.Unknown,)
                "", id, "Unreachable code");
        }
            string CertificateOrDescription,
            string RequestId,
            string ResponseId,
            string Description,
            string? ErrorMessage)>
        public async Task ReconcileAdcsRequestAsync(AdcsRequest ar)
        {}
        public async Task<AdcsResponseStatus> Get
        {}CertificateStatusAsync(string requestId)
        {}
            if (errorMsg != null)
            {
                _logger.LogError("ADCS Error: {Error}", errorMsg);
                // In C# operators, we usually throw to trigger a requeue, or return a Result with RequeueAfter
                return (AdcsResponseStatus.Unknown,)
                "", requestId, "";
            }
        }   
            // 3. Interact with ADCS
            AdcsResponseStatus status;
            string descOrCert;
            string id;
            string? errorMsg = null;

            if (!string.IsNullOrEmpty(ar.Status?.Id))
            {
                // Existing Request
                (status, descOrCert, id, errorMsg) = await adcsClient.GetExistingCertificateAsync(ar.Status.Id);
                if (errorMsg != null)
                {
                    _logger.LogError("ADCS Error: {Error}", errorMsg);
                    // In C# operators, we usually throw to trigger a requeue, or return a Result with RequeueAfter
                    return;
                }
                if (status == AdcsResponseStatus.Ready)
                {
                    // Certificate is ready, no further action needed
                    {
                        ar.Status.State = "ready";
                        ar.Status.Id = id;
                        ar.Status.Reason = "";
                        await _k8sClient.ReplaceNamespacedCustomObjectStatusAsync(
                            ar,
                            ar.Metadata.NamespaceProperty,
                            ar.Metadata.Name);
                            return;}
                    }
            }
            else
            {}
            {
                // New Request
                (status, descOrCert, id, errorMsg) = await adcsClient.RequestCertificateAsync(ar.Spec.CsrPem, "BasicSSLWebServer");
                if (errorMsg != null)
                {
                    _logger.LogError("ADCS Error: {Error}", errorMsg);
                    // In C# operators, we usually throw to trigger a requeue, or return a Result with RequeueAfter
                    return;
                }
            }       

                    return await _certServ.GetExistingCertificateAsync(ar.Status.Id);
                }
                else
                {
                    throw new InvalidOperationException($"ADCS request in final state: {ar.Status.State}");
                }
            }

            // New request
            var csrPem = System.Text.Encoding.UTF8.GetString(ar.Spec.CsrPem);
            result = await _certServ.RequestCertificateAsync(csrPem, AdcsCertTemplate, ct);

            ar.Status.Id = result.RequestId;
            ar.Status.State = result.Status switch
            {
                AdcsResponseStatus.Ready    => RequestState.Ready,
                AdcsResponseStatus.Pending  => RequestState.Pending,
                AdcsResponseStatus.Errored  => RequestState.Errored,
                AdcsResponseStatus.Rejected => RequestState.Rejected,
                _                          => RequestState.Unknown
            };
            ar.Status.Reason = result.Description;

            return;
        }

        public async Task<AdcsResponseStatus> GetCertificateStatusAsync(string requestId)
        {
            var (status, _, _, errorMsg) = await _certServ.GetExistingCertificateAsync(requestId);
            if (errorMsg != null)
                throw new InvalidOperationException($"ADCS error: {errorMsg}");
            return status;
        }
        public async Task ReconcileAdcsRequestAsync(AdcsRequest ar)
        {
            // 1. Get Issuer
            var issuer = await GetIssuerAsync(ar.Spec.IssuerRef, ar.Metadata.NamespaceProperty);

            // 2. Create ADCS Client
            var (user, pass) = await GetCredentialsAsync(issuer.Spec.SecretName, ar.Metadata.NamespaceProperty);
            var adcsClient = new AdcsCertsrvClient(
                issuer.Spec.ServerUrl,
                user,
                pass,
                issuer.Spec.CaCommonName);

            // 3. Interact with ADCS
            AdcsResponseStatus status;
            string descOrCert;
            string id;
            string? errorMsg = null;

            if (!string.IsNullOrEmpty(ar.Status?.Id))
            {
                // Existing Request
                (status, descOrCert, id, errorMsg) = await adcsClient.GetExistingCertificateAsync(ar.Status.Id);
                if (errorMsg != null)
                {
                    _logger.LogError("ADCS Error: {Error}", errorMsg);
                    // In C# operators, we usually throw to trigger a requeue, or return a Result with RequeueAfter
                    return; 
                }
                if (status == AdcsResponseStatus.Ready)
                {
                    // Certificate is ready, no further action needed
                    return;