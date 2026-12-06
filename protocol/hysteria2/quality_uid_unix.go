//go:build !windows

package hysteria2

import "os"

func selfUID() int { return os.Getuid() }
