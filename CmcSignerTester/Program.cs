using System;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Formats.Asn1;

internal class Program
{
    private static int Main(string[] args)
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

    private static int SelfTest()
    {
        // Generate ephemeral RSA key and CSR
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=Test CSR", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        byte[] csrDer = req.CreateSigningRequest();

        // Create ephemeral self-signed cert to act as signer for SignedCms
        using var signerKey = RSA.Create(2048);
        var signerReq = new CertificateRequest("CN=CMCSigner", signerKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var signerCert = signerReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365));

        // Call the composer
        var cmcBytes = CmcSigner.CmcComposer.CreateSignedCmcFromPkcs10(csrDer, signerCert, includeCertificateChain: false, hashAlgorithm: "SHA256");

        Console.WriteLine($"Produced SignedData length: {cmcBytes.Length}");

        // Decode SignedCms
        var signedCms = new SignedCms();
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
        var reader = new AsnReader(eContent, AsnEncodingRules.DER);
        var pkidataSeq = reader.ReadSequence();

        // controlSequence (empty expected)
        var controlSeq = pkidataSeq.ReadSequence();
        Console.WriteLine($"controlSequence has data: {controlSeq.HasData}");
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

        var tcrTag = new Asn1Tag(TagClass.ContextSpecific, 0, true);
        var tcrReader = reqSequence.ReadSequence(tcrTag);

        // Inside the [0] we wrote the contents of TaggedCertificationRequest: SEQUENCE { bodyPartID, certificationRequest }
        var tcrInner = tcrReader.ReadSequence();
        var bodyPartId = tcrInner.ReadInteger();
        Console.WriteLine($"TaggedCertificationRequest.bodyPartID = {bodyPartId}");

        // certificationRequest is an encoded CertificationRequest
        var certReqEncoded = tcrInner.ReadEncodedValue().ToArray();
        Console.WriteLine($"CertificationRequest DER length = {certReqEncoded.Length}");

        // Parse the CertificationRequest to extract subject
        var crReader = new AsnReader(certReqEncoded, AsnEncodingRules.DER);
        var crSeq = crReader.ReadSequence();
        var cri = crSeq.ReadSequence(); // certificationRequestInfo
        var version = cri.ReadInteger();
        var subjectEncoded = cri.ReadEncodedValue().ToArray();
        var subjectName = new X500DistinguishedName(subjectEncoded);
        Console.WriteLine($"CertificationRequest subject: {subjectName.Name}");

        return 0;
    }
}
