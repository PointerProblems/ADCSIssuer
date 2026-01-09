using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CmcSigner
{
    /// <summary>
    /// Small CLI test harness for manual testing during development.
    /// Usage: CmcSigner <csr.der> <pfx.pfx> <pfxPassword?>
    /// Writes DER to stdout on success.
    /// </summary>
    internal static class Program
    {
        private static int Main(string[] args)
        {
            // Self-test mode: generate ephemeral CSR + signer cert, create CMC, then decode and display PKIData fields.
            if (args.Length == 1 && args[0] == "--selftest")
            {
                try
                {
                    return SelfTest();
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("Selftest error: " + ex);
                    return 1;
                }
            }

            if (args.Length < 2)
            {
                Console.Error.WriteLine("Usage: CmcSigner <csr.der> <pfx.pfx> [pfxPassword]");
                Console.Error.WriteLine("       CmcSigner --selftest");
                return 2;
            }

            var csrPath = args[0];
            var pfxPath = args[1];
            var pw = args.Length >= 3 ? args[2] : null;

            try
            {
                var csr = File.ReadAllBytes(csrPath);
                var pfx = File.ReadAllBytes(pfxPath);

                using var cert = new X509Certificate2(pfx, pw, X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet);

                var cmc = CmcComposer.CreateSignedCmcFromPkcs10(csr, cert, includeCertificateChain: true, hashAlgorithm: "SHA256");

                // write to stdout
                using var stdout = Console.OpenStandardOutput();
                stdout.Write(cmc, 0, cmc.Length);
                return 0;
            }
            catch (NotImplementedException)
            {
                Console.Error.WriteLine("Not implemented: CreateSignedCmcFromPkcs10 is not yet implemented.");
                return 3;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Error: " + ex.Message);
                return 1;
            }
        }

        private static int SelfTest()
        {
            // Generate ephemeral RSA key and CSR
            using var rsa = RSA.Create(2048);
            var req = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=Test CSR", rsa, System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
            byte[] csrDer = req.CreateSigningRequest();

            // Create ephemeral self-signed cert to act as signer for SignedCms
            using var signerKey = RSA.Create(2048);
            var signerReq = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=CMCSigner", signerKey, System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
            var signerCert = signerReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365));

            // Call the composer
            var cmcBytes = CmcComposer.CreateSignedCmcFromPkcs10(csrDer, signerCert, includeCertificateChain: false, hashAlgorithm: "SHA256");

            Console.WriteLine($"Produced SignedData length: {cmcBytes.Length}");

            // Decode SignedCms
            var signedCms = new System.Security.Cryptography.Pkcs.SignedCms();
            signedCms.Decode(cmcBytes);
            Console.WriteLine($"SignedCms ContentType: {signedCms.ContentInfo.ContentType.Value}");

            // Extract encapsulated content (should be PKIData)
            var eContent = signedCms.ContentInfo.Content;
            if (eContent == null || eContent.Length == 0)
            {
                Console.WriteLine("No encapsulated content present.");
                return 1;
            }

            Console.WriteLine($"Encapsulated content length: {eContent.Length}");

            // Parse PKIData
            var reader = new System.Formats.Asn1.AsnReader(eContent, System.Formats.Asn1.AsnEncodingRules.DER);
            var pkidataSeq = reader.ReadSequence();

            // controlSequence (empty expected)
            var controlSeq = pkidataSeq.ReadSequence();
            Console.WriteLine($"controlSequence elements: (hasData={controlSeq.HasData})");
            if (controlSeq.HasData) { var _ = controlSeq.ReadEncodedValue(); }
            controlSeq.ThrowIfNotEmpty();

            // reqSequence
            var reqSequence = pkidataSeq.ReadSequence();
            // Expect one element: TaggedRequest tcr [0]
            if (!reqSequence.HasData)
            {
                Console.WriteLine("reqSequence is empty");
                return 1;
            }

            var tcrTag = new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 0, true);
            var tcrReader = reqSequence.ReadSequence(tcrTag);

            // Inside the [0] we wrote the contents of TaggedCertificationRequest: SEQUENCE { bodyPartID, certificationRequest }
            var tcrInner = tcrReader.ReadSequence();
            var bodyPartId = tcrInner.ReadInteger();
            Console.WriteLine($"TaggedCertificationRequest.bodyPartID = {bodyPartId}");

            // certificationRequest is an encoded CertificationRequest
            var certReqEncoded = tcrInner.ReadEncodedValue().ToArray();
            Console.WriteLine($"CertificationRequest DER length = {certReqEncoded.Length}");

            // Parse the CertificationRequest to extract subject
            var crReader = new System.Formats.Asn1.AsnReader(certReqEncoded, System.Formats.Asn1.AsnEncodingRules.DER);
            var crSeq = crReader.ReadSequence();
            var cri = crSeq.ReadSequence(); // certificationRequestInfo
            var version = cri.ReadInteger();
            var subjectEncoded = cri.ReadEncodedValue().ToArray();
            var subjectName = new System.Security.Cryptography.X509Certificates.X500DistinguishedName(subjectEncoded);
            Console.WriteLine($"CertificationRequest subject: {subjectName.Name}");

            return 0;
        }
    }
}
