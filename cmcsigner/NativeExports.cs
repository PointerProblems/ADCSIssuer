using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace CmcSigner
{
    internal enum NativeError : int
    {
        Success = 0,
        InvalidInput = 1,
        PfxLoadFailed = 2,
        CmcCompositionFailed = 3,
        CmsSigningFailed = 4,
        MemoryAllocationFailed = 5,
        InternalException = 6
    }

    public static class NativeExports
    {
        // Last operation results (for retrieval by unmanaged callers)
        private static int s_lastError = (int)NativeError.Success;
        private static int s_lastOutputLen = 0;
        /// <summary>
        /// Native ABI wrapper to create a signed CMC request from CSR and PFX bytes.
        /// Memory for the returned DER is allocated with CoTaskMemAlloc and must be freed by the caller with CoTaskMemFree.
        /// </summary>
        /// <param name="csrPtr">Pointer to CSR DER bytes</param>
        /// <param name="csrLen">Length of CSR</param>
        /// <param name="pfxPtr">Pointer to PFX bytes (PKCS#12)</param>
        /// <param name="pfxLen">Length of PFX</param>
        /// <param name="pfxPasswordPtr">Pointer to UTF-8 password bytes (optional)</param>
        /// <param name="pfxPasswordLen">Length of password in bytes</param>
        /// <param name="hashAlgId">1=SHA256,2=SHA384,3=SHA512</param>
        /// <param name="includeChainFlag">0=false,1=true</param>
        /// <param name="outBufPtr">Out: pointer to allocated buffer (CoTaskMemAlloc)</param>
        /// <param name="outBufLen">Out: length of buffer</param>
        /// <returns>int error code (0 == success)</returns>
        [UnmanagedCallersOnly(EntryPoint = "CreateSignedCmcFromPkcs10_Native", CallConvs = new[] { typeof(System.Runtime.CompilerServices.CallConvStdcall) })]
        public static IntPtr CreateSignedCmcFromPkcs10_Native(
            IntPtr csrPtr,
            int csrLen,
            IntPtr pfxPtr,
            int pfxLen,
            IntPtr pfxPasswordPtr,
            int pfxPasswordLen,
            int hashAlgId,
            int includeChainFlag)
        {
            // Reset last results
            s_lastError = (int)NativeError.Success;
            s_lastOutputLen = 0;

            try
            {
                if (csrPtr == IntPtr.Zero || csrLen <= 0)
                {
                    s_lastError = (int)NativeError.InvalidInput;
                    return IntPtr.Zero;
                }

                byte[] csr = new byte[csrLen];
                Marshal.Copy(csrPtr, csr, 0, csrLen);

                byte[] pfx = Array.Empty<byte>();
                if (pfxPtr != IntPtr.Zero && pfxLen > 0)
                {
                    pfx = new byte[pfxLen];
                    Marshal.Copy(pfxPtr, pfx, 0, pfxLen);
                }

                string? password = null;
                if (pfxPasswordPtr != IntPtr.Zero && pfxPasswordLen > 0)
                {
                    byte[] pwBytes = new byte[pfxPasswordLen];
                    Marshal.Copy(pfxPasswordPtr, pwBytes, 0, pfxPasswordLen);
                    password = System.Text.Encoding.UTF8.GetString(pwBytes);
                    // zero pwBytes after use
                    Array.Clear(pwBytes, 0, pwBytes.Length);
                }

                X509Certificate2 signerCert;
                try
                {
                    signerCert = new X509Certificate2(pfx, password, X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet);
                }
                catch
                {
                    s_lastError = (int)NativeError.PfxLoadFailed;
                    return IntPtr.Zero;
                }

                // Map hashAlgId to name
                string hashName = hashAlgId switch
                {
                    2 => "SHA384",
                    3 => "SHA512",
                    _ => "SHA256",
                };

                try
                {
                    byte[] result = CmcComposer.CreateSignedCmcFromPkcs10(csr, signerCert, includeChainFlag != 0, hashName, null);

                    if (result == null || result.Length == 0)
                    {
                        s_lastError = (int)NativeError.CmcCompositionFailed;
                        return IntPtr.Zero;
                    }

                    IntPtr native = Marshal.AllocCoTaskMem(result.Length);
                    if (native == IntPtr.Zero)
                    {
                        s_lastError = (int)NativeError.MemoryAllocationFailed;
                        return IntPtr.Zero;
                    }

                    Marshal.Copy(result, 0, native, result.Length);
                    s_lastOutputLen = result.Length;

                    return native;
                }
                catch (NotImplementedException)
                {
                    s_lastError = (int)NativeError.CmcCompositionFailed;
                    return IntPtr.Zero;
                }
                catch (Exception)
                {
                    s_lastError = (int)NativeError.InternalException;
                    return IntPtr.Zero;
                }
                finally
                {
                    try { signerCert.Reset(); } catch { }
                }
            }
            catch
            {
                s_lastError = (int)NativeError.InternalException;
                return IntPtr.Zero;
            }
        }

        [UnmanagedCallersOnly(EntryPoint = "GetLastNativeError", CallConvs = new[] { typeof(System.Runtime.CompilerServices.CallConvStdcall) })]
        public static int GetLastNativeError()
        {
            return s_lastError;
        }

        [UnmanagedCallersOnly(EntryPoint = "GetLastNativeOutputLength", CallConvs = new[] { typeof(System.Runtime.CompilerServices.CallConvStdcall) })]
        public static int GetLastNativeOutputLength()
        {
            return s_lastOutputLen;
        }
    }
}
