using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace CmcSigner
{
    /// <summary>
    /// High-level composer for creating a CMC request from a PKCS#10 CSR and signing it with CMS (SignedData).
    /// TODO: implement ASN.1 CMCData composition and SignedCms usage.
    /// </summary>
    public static class CmcComposer
    {
        /// <summary>
        /// Create a signed CMC request from a PKCS#10 CSR.
        /// </summary>
        /// <param name="pkcs10Der">DER encoded PKCS#10 CSR bytes.</param>
        /// <param name="signerCertificate">Certificate containing private key used to sign the CMC SignedData.</param>
        /// <param name="includeCertificateChain">Whether to include certificate chain in SignedData certificates set.</param>
        /// <param name="hashAlgorithm">Hash algorithm name (e.g., "SHA256").</param>
        /// <param name="additionalSignedAttributes">Optional signed attributes to include.</param>
        /// <returns>DER encoded bytes of the outer CMC request (CMS SignedData containing id-cmcData).</returns>
        public static byte[] CreateSignedCmcFromPkcs10(
            byte[] pkcs10Der,
            X509Certificate2 signerCertificate,
            bool includeCertificateChain = true,
            string hashAlgorithm = "SHA256",
            IEnumerable<AsnEncodedData>? additionalSignedAttributes = null,
            uint? transactionId = null,
            byte[]? senderNonce = null,
            byte[]? popLinkRandom = null,
            byte[]? popLinkWitness = null)
        {
            if (pkcs10Der == null || pkcs10Der.Length == 0)
                throw new ArgumentException("pkcs10Der must be non-empty", nameof(pkcs10Der));
            if (signerCertificate == null)
                throw new ArgumentNullException(nameof(signerCertificate));

            // Build RFC-5272 PKIData with a single TaggedCertificationRequest (PKCS#10)
            // PKIData ::= SEQUENCE {
            //   controlSequence SEQUENCE OF TaggedAttribute,
            //   reqSequence SEQUENCE OF TaggedRequest,
            //   cmsSequence SEQUENCE OF TaggedContentInfo,
            //   otherMsgSequence SEQUENCE OF OtherMsg }
            //
            // TaggedRequest ::= CHOICE { tcr [0] TaggedCertificationRequest, ... }
            // TaggedCertificationRequest ::= SEQUENCE { bodyPartID BodyPartID, certificationRequest CertificationRequest }

            const uint bodyPartId = 1; // single request -> id = 1

            // Build the inner TaggedCertificationRequest as a SEQUENCE
            var innerWriter = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
            innerWriter.PushSequence();
            innerWriter.WriteInteger(bodyPartId);
            // certificationRequest is a CertificationRequest (PKCS#10) DER blob
            innerWriter.WriteEncodedValue(pkcs10Der);
            innerWriter.PopSequence();
            byte[] taggedCertificationRequestEncoded = innerWriter.Encode();

            // For the CHOICE tcr [0] TaggedCertificationRequest the [0] is an EXPLICIT tag
            // so we will write the full encoded TaggedCertificationRequest (SEQUENCE) inside the context-specific container.

            // Build PKIData
            var writer = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
            writer.PushSequence(); // PKIData

            // controlSequence -- optional controls
            writer.PushSequence();

            // helper to write a TaggedAttribute: SEQUENCE { bodyPartID, attrType OBJECT IDENTIFIER, attrValues SET OF AttributeValue }
            void WriteTaggedAttribute(uint bodyPartId, string oid, Action writeValue)
            {
                writer.PushSequence();
                writer.WriteInteger(bodyPartId);
                writer.WriteObjectIdentifier(oid);
                writer.PushSetOf();
                // writeValue should emit a single AttributeValue (ANY)
                writeValue();
                writer.PopSetOf();
                writer.PopSequence();
            }

            // bodyPartID=0 indicates the current PKIData
            const uint currentBodyPart = 0;

            if (transactionId.HasValue)
            {
                // id-cmc-transactionId ::= { id-cmc 5 } -> id-cmc is { id-pkix 7 } -> base 1.3.6.1.5.5.7.7, so transactionId OID = 1.3.6.1.5.5.7.7.5
                WriteTaggedAttribute(currentBodyPart, "1.3.6.1.5.5.7.7.5", () => writer.WriteInteger(transactionId.Value));
            }

            if (senderNonce != null && senderNonce.Length > 0)
            {
                // id-cmc-senderNonce ::= { id-cmc 6 }
                WriteTaggedAttribute(currentBodyPart, "1.3.6.1.5.5.7.7.6", () => writer.WriteOctetString(senderNonce));
            }

            if (popLinkRandom != null && popLinkRandom.Length > 0)
            {
                // id-cmc-popLinkRandom ::= { id-cmc 22 }
                WriteTaggedAttribute(currentBodyPart, "1.3.6.1.5.5.7.7.22", () => writer.WriteOctetString(popLinkRandom));
            }

            if (popLinkWitness != null && popLinkWitness.Length > 0)
            {
                // id-cmc-popLinkWitness ::= { id-cmc 23 }
                WriteTaggedAttribute(currentBodyPart, "1.3.6.1.5.5.7.7.23", () => writer.WriteOctetString(popLinkWitness));
            }

            writer.PopSequence();

            // reqSequence -- contains one TaggedRequest (tcr [0] TaggedCertificationRequest)
            writer.PushSequence();
            var tcrTag = new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 0, isConstructed: true);

            // Build explicit [0] wrapper containing the TaggedCertificationRequest sequence
            var tcrWrapper = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
            tcrWrapper.PushSequence(tcrTag);
            tcrWrapper.WriteEncodedValue(taggedCertificationRequestEncoded);
            tcrWrapper.PopSequence(tcrTag);
            var tcrWrapperBytes = tcrWrapper.Encode();

            // Write the wrapped [0] TaggedCertificationRequest into reqSequence
            writer.WriteEncodedValue(tcrWrapperBytes);
            writer.PopSequence(); // end reqSequence

            // cmsSequence -- empty
            writer.PushSequence();
            writer.PopSequence();

            // otherMsgSequence -- empty
            writer.PushSequence();
            writer.PopSequence();

            writer.PopSequence(); // end PKIData

            byte[] pkidata = writer.Encode();

            // Wrap as ContentInfo with OID id-cct-PKIData = 1.3.6.1.5.5.7.12.2
            var contentInfo = new ContentInfo(new Oid("1.3.6.1.5.5.7.12.2"), pkidata);

            // Prepare SignedCms over the CMCData
            var signedCms = new SignedCms(contentInfo, detached: false);

            // Configure CmsSigner
            var signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, signerCertificate)
            {
                IncludeOption = includeCertificateChain ? X509IncludeOption.ExcludeRoot : X509IncludeOption.EndCertOnly
            };

            // Map hash algorithm name to digest OID
            signer.DigestAlgorithm = hashAlgorithm?.ToUpperInvariant() switch
            {
                "SHA384" => new Oid("2.16.840.1.101.3.4.2.2"),
                "SHA512" => new Oid("2.16.840.1.101.3.4.2.3"),
                _ => new Oid("2.16.840.1.101.3.4.2.1"), // SHA256
            };

            // Optionally add additional signed attributes
            if (additionalSignedAttributes != null)
            {
                foreach (var a in additionalSignedAttributes)
                {
                    signer.SignedAttributes.Add(new Pkcs9AttributeObject(a.Oid, a.RawData));
                }
            }

            // Compute signature
            signedCms.ComputeSignature(signer);

            // Encode and return
            return signedCms.Encode();
        }
    }
}
