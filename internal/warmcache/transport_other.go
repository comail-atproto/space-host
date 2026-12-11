//go:build !linux

package warmcache

func Harden() error                                        { return ErrInvalid }
func Restore() ([]byte, error)                             { return nil, nil }
func Save([]byte) error                                    { return ErrInvalid }
func Pull(string) ([]byte, error)                          { return nil, ErrInvalid }
func Serve(string, func() ([]byte, error)) (func(), error) { return nil, ErrInvalid }
