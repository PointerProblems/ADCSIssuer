NativeAOT publish instructions

This project exposes native exports via `UnmanagedCallersOnly` (see `NativeExports.cs`). To produce a native Windows x64 library using NativeAOT, run:

```pwsh
dotnet publish CmcSigner\CmcSigner.csproj -c Release -r win-x64 /p:PublishAot=true /p:SelfContained=true
```

Notes:
- The produced native files will be under `CmcSigner\bin\Release\net7.0\win-x64\publish`.
- On Windows the file you will use from Go will typically be `CmcSigner.dll` (the NativeAOT build produces a native PE with exported symbols).
- If you need a Linux shared object, use `-r linux-x64` instead and build on the target platform.
- Address the security advisories in the project packages before production use (upgrade `System.Formats.Asn1` and `System.Security.Cryptography.Pkcs`).

Freeing memory:
- The managed export returns a `CoTaskMem` allocated buffer (via `Marshal.AllocCoTaskMem`). Free it from native code using `CoTaskMemFree` (ole32.dll) or from Go via calling `ole32.CoTaskMemFree`.

Interop expectations:
- Exported functions:
  - `CreateSignedCmcFromPkcs10_Native` -> returns `void*` (IntPtr) or `NULL` on failure. Check `GetLastNativeError()` and `GetLastNativeOutputLength()` for details.
  - `GetLastNativeError()` -> int
  - `GetLastNativeOutputLength()` -> int

Go example included in `go-example` demonstrates loading the DLL and invoking the exports.
