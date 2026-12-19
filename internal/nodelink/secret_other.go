//go:build !goexperiment.runtimesecret || !linux || (!amd64 && !arm64)

package nodelink

// Non-experimental builds still keep parsed keys in memory only and clear the
// transient PEM buffers. The runtime owns the lifetime of the parsed signer.
func secretDo(f func()) { f() }
