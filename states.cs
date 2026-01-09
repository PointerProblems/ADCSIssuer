using System;
using System.Threading;
using System.Threading.Tasks;

namespace Adcs
{
    // Mirrors your api.State values (string enum in Go)
    public enum RequestState
    {
        Unknown = 0,
        Pending,
        Ready,
        Errored,
        Rejected
    }

    public sealed class AdcsRequestStatus
    {
        public string Id { get; set; } = "";
        public RequestState State { get; set; } = RequestState.Unknown;
        public string Reason { get; set; } = "";
    }

    public sealed class AdcsRequestSpec
    {
        public byte[] CsrPem { get; set; } = Array.Empty<byte>();
    }

    public sealed class AdcsRequest
    {
        public AdcsRequestSpec Spec { get; } = new();
        public AdcsRequestStatus Status { get; } = new();
    }

    public sealed class Issuer
    {
        private readonly IAdcsCertsrv _certServ;

        public TimeSpan RetryInterval { get; }
        public TimeSpan StatusCheckInterval { get; }

        private const string AdcsCertTemplate = "BasicSSLWebServer";

        public Issuer(IAdcsCertsrv certServ, TimeSpan retryInterval, TimeSpan statusCheckInterval)
        {
            _certServ = certServ;
            RetryInterval = retryInterval;
            StatusCheckInterval = statusCheckInterval;
        }

        public async Task<(byte[]? Cert, byte[] CaChain)> IssueAsync(AdcsRequest ar, CancellationToken ct = default)
        {
            (AdcsResponseStatus Status, string Desc, string Id) result;

            if (ar.Status.State != RequestState.Unknown)
            {
                // Only Pending continues processing; others are final
                if (ar.Status.State == RequestState.Pending)
                {
                    if (string.IsNullOrWhiteSpace(ar.Status.Id))
                        throw new InvalidOperationException("ADCS ID not set.");

                    result = await _certServ.GetExistingCertificateAsync(ar.Status.Id, ct).ConfigureAwait(false);
                }
                else
                {
                    // Nothing to do
                    var ca0 = await _certServ.GetCaCertificateChainAsync(ct).ConfigureAwait(false);
                    return (null, System.Text.Encoding.ASCII.GetBytes(ca0));
                }
            }
            else
            {
                var csrString = System.Text.Encoding.ASCII.GetString(ar.Spec.CsrPem);
                result = await _certServ.RequestCertificateAsync(csrString, AdcsCertTemplate, ct).ConfigureAwait(false);
            }

            byte[]? cert = null;

            switch (result.Status)
            {
                case AdcsResponseStatus.Pending:
                    ar.Status.State = RequestState.Pending;
                    ar.Status.Id = result.Id;
                    ar.Status.Reason = result.Desc;
                    break;

                case AdcsResponseStatus.Ready:
                    ar.Status.State = RequestState.Ready;
                    ar.Status.Id = result.Id;
                    ar.Status.Reason = "";
                    cert = System.Text.Encoding.ASCII.GetBytes(result.Desc);
                    break;

                case AdcsResponseStatus.Rejected:
                    ar.Status.State = RequestState.Rejected;
                    ar.Status.Id = result.Id;
                    ar.Status.Reason = result.Desc;
                    break;

                case AdcsResponseStatus.Errored:
                default:
                    ar.Status.State = RequestState.Errored;
                    ar.Status.Id = result.Id;
                    ar.Status.Reason = result.Desc;
                    break;
            }

            var ca = await _certServ.GetCaCertificateChainAsync(ct).ConfigureAwait(false);
            return (cert, System.Text.Encoding.ASCII.GetBytes(ca));
        }
    }
}
