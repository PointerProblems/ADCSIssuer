package main

// Minimal example showing how to load the native CmcSigner export on Windows and call the exported functions.
// This example demonstrates calling the exported functions with null inputs to show error retrieval.

import (
	"fmt"
	"syscall"
	"unsafe"
)

func main() {
	// Adjust DLL name to the actual produced native artifact. When publishing NativeAOT on Windows x64 this is likely
	// `CmcSigner.dll` in the publish folder.
	dllName := "CmcSigner.dll"
	lib, err := syscall.LoadLibrary(dllName)
	if err != nil {
		fmt.Printf("LoadLibrary failed: %v\n", err)
		return
	}
	defer syscall.FreeLibrary(lib)

	procCreate := syscall.NewProc("CreateSignedCmcFromPkcs10_Native")
	procGetErr := syscall.NewProc("GetLastNativeError")
	procGetLen := syscall.NewProc("GetLastNativeOutputLength")

	// Call CreateSignedCmcFromPkcs10_Native with NULL pointers to demonstrate error handling
	// Signature (in C terms): void* CreateSignedCmcFromPkcs10_Native(void* csrPtr, int csrLen, void* pfxPtr, int pfxLen, void* pfxPasswordPtr, int pfxPasswordLen, int hashAlgId, int includeChainFlag)
	r, _, callErr := procCreate.Call(
		0, // csrPtr
		0, // csrLen
		0, // pfxPtr
		0, // pfxLen
		0, // pfxPasswordPtr
		0, // pfxPasswordLen
		uintptr(1), // hashAlgId -> 1 = SHA256
		uintptr(0), // includeChainFlag = false
	)
	if callErr != syscall.Errno(0) {
		fmt.Printf("Call failed: %v\n", callErr)
	}

	if r == 0 {
		// get last error and length
		errCode, _, _ := procGetErr.Call()
		outLen, _, _ := procGetLen.Call()
		fmt.Printf("CreateSignedCmcFromPkcs10_Native returned NULL. lastError=%d lastLen=%d\n", int(errCode), int(outLen))
		return
	}

	// On success, r is a pointer to CoTaskMem allocated buffer containing DER bytes.
	bufPtr := uintptr(r)
	length, _, _ := procGetLen.Call()
	buf := make([]byte, int(length))
	// Copy memory from native pointer into Go slice
	mem := unsafe.Pointer(bufPtr)
	copy((*[1 << 30]byte)(mem)[:int(length):int(length)], buf)

	fmt.Printf("Received %d bytes\n", int(length))

	// Free the CoTaskMem allocation via ole32.CoTaskMemFree
	ole32 := syscall.NewLazyDLL("ole32.dll")
	coTaskMemFree := ole32.NewProc("CoTaskMemFree")
	coTaskMemFree.Call(bufPtr)

	// For production, replace the NULL-call demo with proper allocation of buffers containing CSR and PFX,
	// and marshal pointers using unsafe.Pointer(&slice[0]).
}
