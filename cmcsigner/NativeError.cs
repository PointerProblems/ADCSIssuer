using System.Runtime.InteropServices;

namespace CmcSigner
{
    public static class NativeErrorHelpers
    {
        // Optional: helper to convert error code to message
        public static string GetErrorMessage(int code) => code switch
        {
            (int)NativeError.Success => "Success",
            (int)NativeError.InvalidInput => "Invalid input or empty CSR",
            (int)NativeError.PfxLoadFailed => "Failed to load PFX (bad password or invalid file)",
            (int)NativeError.CmcCompositionFailed => "Failed to compose CMC structure",
            (int)NativeError.CmsSigningFailed => "CMS signing failed",
            (int)NativeError.MemoryAllocationFailed => "Memory allocation failed",
            (int)NativeError.InternalException => "Internal exception occurred",
            _ => "Unknown error"
        };
    }
}
