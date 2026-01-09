Go example

This folder contains a minimal Go example that demonstrates loading the native `CmcSigner` export and calling the exported functions.

Steps:

1. Publish the native CmcSigner with NativeAOT (Windows x64):

```pwsh
# from the repository root
dotnet publish CmcSigner\CmcSigner.csproj -c Release -r win-x64 /p:PublishAot=true /p:SelfContained=true
```

2. Copy the produced `CmcSigner.dll` from `CmcSigner\bin\Release\net7.0\win-x64\publish` into `go-example` or adjust `dllName` in `main.go`.

3. Build and run the Go example (Windows):

```pwsh
cd go-example
go build -o callcmc.exe main.go
./callcmc.exe
```

Note: The example currently demonstrates calling with NULL inputs (so the native function will return an error). To call successfully, allocate and pass pointers to CSR and PFX bytes; see comments in `main.go`.
