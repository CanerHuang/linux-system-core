package platform

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// NICFile is the record's name in [paths] state_dir.
const NICFile = "nics.toml"

// NICRecord keeps in <state_dir>/nics.toml the permanent addresses of this
// host's physical NICs, so that a start can tell whether it runs on the
// machine the setting was made on.
type NICRecord struct {
	path string
}

func NewNICRecord(stateDir string) *NICRecord {
	return &NICRecord{path: filepath.Join(stateDir, NICFile)}
}

// Path is where the record is.
func (r *NICRecord) Path() string { return r.path }

type nicFile struct {
	Permanent []string `toml:"permanent"`
}

const nicHeader = `# The permanent addresses of this host's physical NICs. A systemcore start
# that finds none of them on the host takes it for another machine, a copied
# disk, and gives every bridge of the setting a new mac.

`

// Load reads the record. exists is false, with no error, when there is
// none. An address that does not parse is an error: the record is damaged.
func (r *NICRecord) Load() (addrs []string, exists bool, err error) {
	raw, err := os.ReadFile(r.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if err := CheckTOMLDepth(raw); err != nil {
		return nil, false, fmt.Errorf("%s: %w", r.path, err)
	}
	var f nicFile
	if err := toml.Unmarshal(raw, &f); err != nil {
		return nil, false, fmt.Errorf("%s: %w", r.path, err)
	}
	for i, a := range f.Permanent {
		mac, err := net.ParseMAC(a)
		if err != nil {
			return nil, false, fmt.Errorf("%s: permanent[%d] %q is not a link-layer address", r.path, i, a)
		}
		f.Permanent[i] = mac.String()
	}
	return f.Permanent, true, nil
}

// Save writes addrs as the record, sorted, making the state directory when it
// is not there.
func (r *NICRecord) Save(addrs []string) error {
	f := nicFile{Permanent: slices.Sorted(slices.Values(addrs))}
	body, err := toml.Marshal(f)
	if err != nil {
		return fmt.Errorf("encode the NIC record: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(r.path), 0o755); err != nil {
		return fmt.Errorf("make the state directory: %w", err)
	}
	if err := AtomicWrite(r.path, append([]byte(nicHeader), body...), 0o644); err != nil {
		return fmt.Errorf("write the NIC record: %w", err)
	}
	return nil
}

// PermanentMACs returns the permanent addresses of the physical NICs among
// links, sorted and each once.
func PermanentMACs(links []Link) []string {
	var out []string
	for _, l := range links {
		if l.Physical() && l.PermMAC != "" {
			out = append(out, strings.ToLower(l.PermMAC))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
