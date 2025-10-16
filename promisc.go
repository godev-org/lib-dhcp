package dhcp

import (
	"log"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	SIOCGIFFLAGS = 0x8913
	SIOCSIFFLAGS = 0x8914
	IFF_PROMISC  = 0x0100
)

type ifreqFlags struct {
	Name  [unix.IFNAMSIZ]byte
	Flags uint16
	_     [22]byte
}

func SetPromisc(iface string, on bool) {
	if len(iface) == 0 || len(iface) >= unix.IFNAMSIZ {
		log.Fatalf("invalid ifname: %q", iface)
	}

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		log.Fatalf("open control socket: %v", err)
	}
	defer unix.Close(fd)

	var ifr ifreqFlags
	copy(ifr.Name[:], iface)

	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(SIOCGIFFLAGS), uintptr(unsafe.Pointer(&ifr)))
	if errno != 0 {
		log.Fatalf("SIOCGIFFLAGS(%s): %v", iface, errno)
	}

	orig := ifr.Flags
	if on {
		ifr.Flags |= IFF_PROMISC
	} else {
		ifr.Flags &^= IFF_PROMISC
	}
	if ifr.Flags == orig {
		return
	}

	_, _, errno = unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(SIOCSIFFLAGS), uintptr(unsafe.Pointer(&ifr)))
	if errno != 0 {
		log.Fatalf("SIOCSIFFLAGS(%s): %v", iface, errno)
	}
}

func IsPromisc(iface string) bool {
	if len(iface) == 0 || len(iface) >= unix.IFNAMSIZ {
		log.Fatalf("invalid ifname: %q", iface)
	}

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		log.Fatalf("open control socket: %v", err)
	}
	defer unix.Close(fd)

	var ifr ifreqFlags
	copy(ifr.Name[:], iface)

	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(SIOCGIFFLAGS), uintptr(unsafe.Pointer(&ifr)))
	if errno != 0 {
		log.Fatalf("SIOCGIFFLAGS(%s): %v", iface, errno)
	}
	return (ifr.Flags & IFF_PROMISC) != 0
}
