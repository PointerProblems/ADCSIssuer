using System;
using System.Threading;
using System.Threading.Tasks;

namespace AdcsV2
{
    public class CertificateManager
    {
        private readonly IAdcsClient _client;
        
        public CertificateManager(IAdcsClient client)
        {
            _client = client;
        }

        /// <summary>
        /// Main entry point for processing a request.
        /// Handles the state transitions: Unknown -> Submit -> Pending -> Check -> Ready
        /// </summary>
        public async Task ProcessRequestAsync(AdcsRequest req, CancellationToken ct)
        {
            (RequestState newState, string resultData, string adcsId) result;

            try
            {
                if (req.State == RequestState.Unknown)
                {
                    Console.WriteLine($"[Manager] Submitting new CSR for Template: {req.TemplateName}...");
                    result = await _client.SubmitRequestAsync(req.CsrPem, req.TemplateName, ct);
                }
                else if (req.State == RequestState.Pending)
                {
                    Console.WriteLine($"[Manager] Checking status for ADCS ID: {req.AdcsRequestId}...");
                    result = await _client.CheckStatusAsync(req.AdcsRequestId, ct);
                }
                else
                {
                    return; // Already final state
                }

                // Update State Object
                req.State = result.newState;
                req.AdcsRequestId = result.adcsId;

                switch (result.newState)
                {
                    case RequestState.Ready:
                        req.ResultCertificate = result.resultData;
                        req.StatusMessage = "Success";
                        Console.WriteLine("[Manager] Certificate Issued Successfully.");
                        break;
                    case RequestState.Pending:
                        req.StatusMessage = result.resultData;
                        Console.WriteLine($"[Manager] Request Pending: {result.resultData}");
                        break;
                    case RequestState.Rejected:
                        req.StatusMessage = result.resultData;
                        Console.WriteLine($"[Manager] Request Rejected: {result.resultData}");
                        break;
                    case RequestState.Errored:
                        req.StatusMessage = result.resultData;
                        Console.WriteLine($"[Manager] Error: {result.resultData}");
                        break;
                }
            }
            catch (Exception ex)
            {
                req.State = RequestState.Errored;
                req.StatusMessage = ex.Message;
                Console.WriteLine($"[Manager] Exception: {ex.Message}");
            }
        }
    }
}