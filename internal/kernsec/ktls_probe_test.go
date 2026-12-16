package kernsec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tls rule (CVE-2026-145930 "Dirty Wrap") must skip exactly the hosts
// where `install tls /bin/false` would break something at the next boot:
// a bond (bonding depends on tls), a NIC whose driver depends on tls, or
// live kTLS sockets. An idle holder (bonding with no bond, cxgb4 with no
// Chelsio NIC: what the fleet had on 2026-12-16) must NOT skip it.

func writeHostFileTLS(t *testing.T, root, path, body string) {
	t.Helper()
	full := filepath.Join(root, path[1:])
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// addNetIface creates /sys/class/net/<name>, with a driver module link
// when module != "".
func addNetIface(t *testing.T, root, name, module string) {
	t.Helper()
	drv := filepath.Join(root, "sys/class/net", name, "device", "driver")
	if err := os.MkdirAll(drv, 0o755); err != nil {
		t.Fatal(err)
	}
	if module != "" {
		if err := os.Symlink("../../../../../module/"+module, filepath.Join(drv, "module")); err != nil {
			t.Fatal(err)
		}
	}
}

// holdTLS lists modules in /sys/module/tls/holders, as the kernel does
// for each loaded module that depends on tls.
func holdTLS(t *testing.T, root string, mods ...string) {
	t.Helper()
	for _, m := range mods {
		if err := os.MkdirAll(filepath.Join(root, "sys/module/tls/holders", m), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDetectKTLSNeed_CleanHost(t *testing.T) {
	root := withHostProfileRoot(t)
	addNetIface(t, root, "eno1np0", "bnxt_en")
	if need, note := detectKTLSNeed(); need {
		t.Fatalf("clean host must not need tls; got %q", note)
	}
}

// saf / vega / pegasus / vault / bootes / ursa / phoenix / devel on
// 2026-12-16: bonding loaded and holding tls, no bond anywhere. Blocking
// is safe there and is the whole point of the rule.
func TestDetectKTLSNeed_IdleBondingIsNotANeed(t *testing.T) {
	root := withHostProfileRoot(t)
	writeHostModules(t, root, "bonding", "tls")
	holdTLS(t, root, "bonding")
	addNetIface(t, root, "enp6s0", "r8169")
	addNetIface(t, root, "vmbr0", "")
	writeHostFileTLS(t, root, "/etc/network/interfaces",
		"auto vmbr0\niface vmbr0 inet static\n\tbridge-ports enp6s0\n\t# bond-slaves eno1 eno2 (old)\n")
	if need, note := detectKTLSNeed(); need {
		t.Fatalf("an idle bonding with no bond must not skip the tls block; got %q", note)
	}
}

func TestDetectKTLSNeed_BondInterface(t *testing.T) {
	root := withHostProfileRoot(t)
	if err := os.MkdirAll(filepath.Join(root, "sys/class/net/bond0/bonding"), 0o755); err != nil {
		t.Fatal(err)
	}
	need, note := detectKTLSNeed()
	if !need || !strings.Contains(note, "bond interface") {
		t.Fatalf("bond0 up must skip the tls block; got %v %q", need, note)
	}
}

func TestDetectKTLSNeed_BondConfig(t *testing.T) {
	cases := []struct {
		name, path, body string
		want             bool
	}{
		{"ifcfg master", "/etc/sysconfig/network-scripts/ifcfg-bond0", "DEVICE=bond0\nTYPE=Bond\nBONDING_OPTS=\"mode=802.3ad\"\n", true},
		{"ifcfg bonding_opts only", "/etc/sysconfig/network-scripts/ifcfg-bond0", "DEVICE=bond0\nBONDING_OPTS=\"mode=1\"\n", true},
		// virgo/earth/mars/orion (EL8): network-functions defines
		// bond_master_exists (); a looser scan took it for a bond.
		{"EL8 network-functions helper", "/etc/sysconfig/network-scripts/network-functions", "bond_master_exists ()\n{\n  bond_module=1\n}\n", false},
		{"ifcfg plain NIC", "/etc/sysconfig/network-scripts/ifcfg-eno1", "DEVICE=eno1\nTYPE=Ethernet\nONBOOT=yes\n", false},
		{"debian bond-slaves", "/etc/network/interfaces", "iface bond0 inet manual\n    bond-slaves eno1 eno2\n    bond-mode 802.3ad\n", true},
		{"debian commented bond", "/etc/network/interfaces", "#   bond-slaves eno1 eno2\nauto vmbr0\n", false},
		{"NM bond", "/etc/NetworkManager/system-connections/bond0.nmconnection", "[connection]\nid=bond0\ntype=bond\n", true},
		{"NM bond port", "/etc/NetworkManager/system-connections/eno1.nmconnection", "[connection]\nid=eno1\ntype=ethernet\nport-type=bond\ncontroller=bond0\n", true},
		{"NM bridge port", "/etc/NetworkManager/system-connections/eno1.nmconnection", "[connection]\ntype=ethernet\nmaster=br0\nslave-type=bridge\n", false},
		{"netplan bonds", "/etc/netplan/50-cloud-init.yaml", "network:\n  bonds:\n    bond0:\n      interfaces: [eno1, eno2]\n", true},
		{"systemd netdev", "/etc/systemd/network/10-bond0.netdev", "[NetDev]\nName=bond0\nKind=bond\n", true},
		{"systemd network member", "/etc/systemd/network/20-eno1.network", "[Match]\nName=eno1\n[Network]\nBond=bond0\n", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := withHostProfileRoot(t)
			writeHostFileTLS(t, root, c.path, c.body)
			if need, note := detectKTLSNeed(); need != c.want {
				t.Fatalf("%s: need=%v (%q), want %v", c.path, need, note, c.want)
			}
		})
	}
}

func TestDetectKTLSNeed_NICDriverHoldsTLS(t *testing.T) {
	root := withHostProfileRoot(t)
	holdTLS(t, root, "mlx5_core")
	addNetIface(t, root, "ens1f0np0", "mlx5_core")
	need, note := detectKTLSNeed()
	if !need || !strings.Contains(note, "mlx5_core") {
		t.Fatalf("a NIC on mlx5_core holding tls must skip the tls block; got %v %q", need, note)
	}
}

// A kTLS-offload driver needs tls even when the running kernel's build
// does not link it: the next kernel package may, and dracut copies the
// block into that kernel's initramfs.
func TestDetectKTLSNeed_OffloadDriverAlwaysNeedsTLS(t *testing.T) {
	root := withHostProfileRoot(t)
	addNetIface(t, root, "ens1f0np0", "mlx5_core")
	need, note := detectKTLSNeed()
	if !need || !strings.Contains(note, "mlx5_core") {
		t.Fatalf("a NIC on mlx5_core must skip the tls block; got %v %q", need, note)
	}
}

// An installed kernel that is not running yet: its modules.dep says the
// NIC's driver depends on tls (here indirectly, through a helper; depmod
// writes the whole closure), so the next boot would lose the NIC.
func TestDetectKTLSNeed_InstalledKernelModulesDep(t *testing.T) {
	root := withHostProfileRoot(t)
	addNetIface(t, root, "eth0", "foo_eth")
	writeHostFileTLS(t, root, "/lib/modules/6.12.0-old/modules.dep",
		"kernel/drivers/net/foo-eth.ko.xz:\nkernel/net/tls/tls.ko.xz:\n")
	if need, note := detectKTLSNeed(); need {
		t.Fatalf("foo_eth does not depend on tls in any kernel; got %q", note)
	}
	writeHostFileTLS(t, root, "/lib/modules/6.12.0-new/modules.dep",
		"kernel/drivers/net/foo-eth.ko.xz: kernel/drivers/net/foo-lib.ko.xz kernel/net/tls/tls.ko.xz\nkernel/net/tls/tls.ko.xz:\n")
	need, note := detectKTLSNeed()
	if !need || !strings.Contains(note, "foo_eth") {
		t.Fatalf("foo_eth depends on tls in an installed kernel; got %v %q", need, note)
	}
}

// A read that fails for another reason than "does not exist" is an
// unknown, and an unknown never reads as OK.
func TestDetectKTLSNeed_ReadErrorsAreUnknown(t *testing.T) {
	t.Run("bond config", func(t *testing.T) {
		root := withHostProfileRoot(t)
		dir := filepath.Join(root, "etc/sysconfig/network-scripts")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		// A symlink loop: ELOOP, never os.IsNotExist, unreadable as root too.
		if err := os.Symlink("ifcfg-bond0", filepath.Join(dir, "ifcfg-bond0")); err != nil {
			t.Fatal(err)
		}
		need, note := detectKTLSNeed()
		if !need || !strings.Contains(note, "could not read") {
			t.Fatalf("an unreadable ifcfg must skip the tls block; got %v %q", need, note)
		}
	})
	t.Run("driver link", func(t *testing.T) {
		root := withHostProfileRoot(t)
		addNetIface(t, root, "eth0", "")
		// A regular file where the module symlink belongs: EINVAL.
		writeHostFileTLS(t, root, "/sys/class/net/eth0/device/driver/module", "x")
		need, note := detectKTLSNeed()
		if !need || !strings.Contains(note, "could not read") {
			t.Fatalf("an unreadable driver link must skip the tls block; got %v %q", need, note)
		}
	})
}

// rosso on 2026-12-16: cxgb4 (via cxgb4i) held tls but no interface used
// it. Loaded is not used: blocking stays safe.
func TestDetectKTLSNeed_LoadedOffloadDriverWithoutNIC(t *testing.T) {
	root := withHostProfileRoot(t)
	writeHostModules(t, root, "cxgb4i", "cxgb4", "tls")
	holdTLS(t, root, "cxgb4")
	addNetIface(t, root, "eno1np0", "bnxt_en")
	addNetIface(t, root, "eno3", "tg3")
	if need, note := detectKTLSNeed(); need {
		t.Fatalf("cxgb4 loaded with no Chelsio NIC must not skip the tls block; got %q", note)
	}
}

func TestDetectKTLSNeed_OpenKTLSSockets(t *testing.T) {
	root := withHostProfileRoot(t)
	writeHostFileTLS(t, root, "/proc/net/tls_stat", "TlsCurrTxSw                     \t0\nTlsCurrRxSw                     \t0\nTlsCurrTxDevice                 \t2\nTlsCurrRxDevice                 \t0\nTlsTxSw                         \t40\n")
	if need, _ := detectKTLSNeed(); !need {
		t.Fatal("open kTLS sockets must skip the tls block")
	}
	writeHostFileTLS(t, root, "/proc/net/tls_stat", "TlsCurrTxSw\t0\nTlsCurrRxSw\t0\nTlsCurrTxDevice\t0\nTlsCurrRxDevice\t0\nTlsTxSw\t40\n")
	if need, note := detectKTLSNeed(); need {
		t.Fatalf("past kTLS use (TlsTxSw) with no open socket must not skip; got %q", note)
	}
}

func TestDetectTLSHolders(t *testing.T) {
	root := withHostProfileRoot(t)
	if got := detectTLSHolders(); got != "" {
		t.Fatalf("tls not loaded: want no holders, got %q", got)
	}
	holdTLS(t, root, "cxgb4", "bonding")
	if got := detectTLSHolders(); got != "bonding cxgb4" {
		t.Fatalf("holders = %q, want %q", got, "bonding cxgb4")
	}
}

func TestSkipReason_TLSGate(t *testing.T) {
	p := HostProfile{NeedsKTLS: true, NeedsKTLSNote: "bond interface present"}
	if r := p.SkipReason("modules.recent_cves.tls"); r != "bond interface present" {
		t.Errorf("NeedsKTLS must skip modules.recent_cves.tls with its note; got %q", r)
	}
	if r := (HostProfile{}).SkipReason("modules.recent_cves.tls"); r != "" {
		t.Errorf("clean host must not skip modules.recent_cves.tls; got %q", r)
	}
	if r := p.SkipReason("modules.recent_cves"); r != "" {
		t.Errorf("NeedsKTLS must not skip the bare modules.recent_cves group; got %q", r)
	}
}

func TestAdvisories_TLSHolders(t *testing.T) {
	const id = "KSEC-MOD-recent_cves-013"
	got := HostProfile{TLSHolders: "bonding"}.Advisories(id, "modules.recent_cves.tls")
	if len(got) != 1 || !strings.Contains(got[0], "modprobe -r bonding tls") {
		t.Fatalf("held tls must advise unloading the holder; got %v", got)
	}
	if got := (HostProfile{}).Advisories(id, "modules.recent_cves.tls"); len(got) != 0 {
		t.Fatalf("no holder, no advisory; got %v", got)
	}
}

func TestTLSRuleRegistered(t *testing.T) {
	for _, r := range Tier1Modules {
		if r.Name == "tls" {
			if r.ID != "KSEC-MOD-recent_cves-013" || r.Group != "modules.recent_cves.tls" || r.Tier != Tier1 {
				t.Fatalf("tls rule = %+v", r)
			}
			return
		}
	}
	t.Fatal("tls is not in Tier1Modules")
}
