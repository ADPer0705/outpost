//go:build linux

package sandbox

import (
	"strconv"
	"testing"
)

func TestTmpfsArgs(t *testing.T) {
	args := tmpfsArgs(512, 128)
	want := map[string]string{
		"/tmp":     strconv.FormatInt(512<<20, 10),
		"/run":     strconv.FormatInt(16<<20, 10),
		"/var/tmp": strconv.FormatInt(512<<20, 10),
		"/dev/shm": strconv.FormatInt(128<<20, 10),
	}
	for i := 0; i < len(args); i++ {
		if args[i] != "--size" {
			continue
		}
		size := args[i+1]
		mount := args[i+3]
		if args[i+2] != "--tmpfs" {
			t.Fatalf("args[%d:%d] = %v, want --size SIZE --tmpfs MOUNT", i, i+4, args[i:i+4])
		}
		if want[mount] != size {
			t.Fatalf("%s size = %s, want %s", mount, size, want[mount])
		}
		delete(want, mount)
		i += 3
	}
	if len(want) != 0 {
		t.Fatalf("missing tmpfs mounts: %v", want)
	}
}

func TestTmpfsArgsDefaults(t *testing.T) {
	args := tmpfsArgs(0, 0)
	if args[1] != strconv.FormatInt(256<<20, 10) {
		t.Fatalf("default /tmp size = %s", args[1])
	}
}
