package disclosure

import (
	"errors"
	"os"
	"syscall"
)

// Closing the descriptor releases the lock even when the workbench stops abruptly.
func acquireLocalWriteLock(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocalBusy
		}
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}
