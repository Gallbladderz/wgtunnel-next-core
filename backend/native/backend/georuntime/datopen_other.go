//go:build !android && !linux && !darwin

package georuntime

import "os"

func openRegularDAT(root *os.Root, name string) (*os.File, error) {
	return root.Open(name)
}
