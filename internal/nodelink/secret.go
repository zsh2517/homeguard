//go:build goexperiment.runtimesecret && linux && (amd64 || arm64)

package nodelink

import "runtime/secret"

func secretDo(f func()) { secret.Do(f) }
