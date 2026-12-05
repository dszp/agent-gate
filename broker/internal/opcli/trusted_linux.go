//go:build linux

package opcli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// OpenTrusted walks from the root using pinned directory descriptors. Every
// directory that can change what the path resolves to must be root-controlled.
func OpenTrusted(path string) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("op_bin must be an absolute path")
	}
	root, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(root)
	var rootStat unix.Stat_t
	if err := unix.Fstat(root, &rootStat); err != nil || rootStat.Uid != 0 || rootStat.Mode&022 != 0 {
		return nil, errors.New("op_bin root must be root-owned and protected from group/world writes")
	}
	dirs := []int{root}
	defer func() {
		for _, fd := range dirs[1:] {
			unix.Close(fd)
		}
	}()
	parts := strings.Split(path, "/")
	for links := 0; len(parts) > 0; {
		part := parts[0]
		parts = parts[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			if len(dirs) > 1 {
				unix.Close(dirs[len(dirs)-1])
				dirs = dirs[:len(dirs)-1]
			}
			continue
		}
		fd, err := unix.Openat(dirs[len(dirs)-1], part, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		var st unix.Stat_t
		err = unix.Fstat(fd, &st)
		kind := st.Mode & unix.S_IFMT
		if err != nil || st.Uid != 0 || (kind != unix.S_IFLNK && st.Mode&022 != 0) {
			unix.Close(fd)
			return nil, errors.New("op_bin path components must be root-owned and protected from group/world writes")
		}
		switch kind {
		case unix.S_IFLNK:
			buf := make([]byte, 4096)
			n, err := unix.Readlinkat(fd, "", buf)
			unix.Close(fd)
			links++
			if err != nil || n >= len(buf) || links > 40 {
				return nil, errors.New("op_bin has an invalid symlink chain")
			}
			target := string(buf[:n])
			if filepath.IsAbs(target) {
				for _, d := range dirs[1:] {
					unix.Close(d)
				}
				dirs = dirs[:1]
			}
			parts = append(strings.Split(target, "/"), parts...)
		case unix.S_IFDIR:
			dirs = append(dirs, fd)
		case unix.S_IFREG:
			if len(parts) == 0 && st.Mode&0111 != 0 {
				return os.NewFile(uintptr(fd), path), nil
			}
			unix.Close(fd)
			return nil, errors.New("op_bin must be an executable regular file")
		default:
			unix.Close(fd)
			return nil, errors.New("invalid op_bin path component")
		}
	}
	return nil, errors.New("op_bin must be an executable regular file")
}
