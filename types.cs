using System;
using System.Threading;
using System.Threading.Tasks;

namespace Adcs
{
    public enum AdcsResponseStatus
    {
        Unknown  = 0,
        Pending  = 1,
        Ready    = 2,
        Errored  = 3,
        Rejected = 4
    }

    public interface IAdcsCertsrv
    {
        // Returns: (status, certificateOrDescription, requestId, error)
        Task<(AdcsResponseStatus Status, string CertificateOrDescription, string RequestId)>
            RequestCertificateAsync(string csrPemOrB64, string template, CancellationToken ct = default);

        Task<(AdcsResponseStatus Status, string CertificateOrDescription, string RequestId)>
            GetExistingCertificateAsync(string requestId, CancellationToken ct = default);

        Task<string> GetCaCertificateAsync(CancellationToken ct = default);
        Task<string> GetCaCertificateChainAsync(CancellationToken ct = default);
    }
}
