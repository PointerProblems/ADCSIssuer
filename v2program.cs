using System;
using System.Threading.Tasks;

namespace AdcsV2
{
    class Program
    {
        static async Task Main(string[] args)
        {
            // 1. Configuration (Load from appsettings.json in real app)
            var config = new AdcsConfig
            {
                BaseUrl = "https://myserver/certsrv",
                Username = "svc_adcs",
                Password = "SecretPassword123!",
                AllowInsecureSsl = true, // Common for internal ADCS
                StatusCheckInterval = "30s" // Check every 30s for demo
            };

            // 2. Setup Services
            using var client = new AdcsClient(config);
            var manager = new CertificateManager(client);

            // 3. Create a Dummy Request
            var myRequest = new AdcsRequest
            {
                CsrPem = "-----BEGIN CERTIFICATE REQUEST-----\nMIIC... (Real CSR) ...\n-----END CERTIFICATE REQUEST-----",
                TemplateName = "WebServer"
            };

            Console.WriteLine("Starting ADCS Service Loop. Press Ctrl+C to stop.");

            // 4. Polling Loop
            while (true)
            {
                if (myRequest.State != RequestState.Ready && 
                    myRequest.State != RequestState.Rejected && 
                    myRequest.State != RequestState.Errored)
                {
                    await manager.ProcessRequestAsync(myRequest, default);
                }
                else
                {
                    Console.WriteLine($"Request finalized with state: {myRequest.State}");
                    break;
                }

                // Wait before next poll (using GoDuration helper)
                var delay = GoDuration.Parse(config.StatusCheckInterval);
                await Task.Delay(delay);
            }
        }
    }
}