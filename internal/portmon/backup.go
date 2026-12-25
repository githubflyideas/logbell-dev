package portmon

import (
	"fmt"

	"github.com/githubflyideas/logbell/internal/secret"
)

// seal returns devs with every credential encrypted.
func (m *Monitor) seal(devs []DeviceConfig) ([]DeviceConfig, error) {
	box, err := m.sealer()
	if err != nil {
		return nil, err
	}
	sealed := make([]DeviceConfig, len(devs))
	for i, d := range devs {
		_ = credentials(&d, func(v string) (string, error) { return box.Seal(v), nil }) // Seal cannot fail, so neither can this
		sealed[i] = d
	}
	return sealed, nil
}

// unseal decrypts the credentials of devs in place and reports whether one was in plain text.
func (m *Monitor) unseal(devs []DeviceConfig) (plain bool, err error) {
	box, err := m.sealer()
	if err != nil {
		return false, err
	}
	for i := range devs {
		if err := credentials(&devs[i], func(v string) (string, error) {
			plain = plain || (v != "" && !secret.Sealed(v))
			return box.Open(v)
		}); err != nil {
			return plain, fmt.Errorf("SNMP credentials of switch %s: %w", devs[i].Addr, err)
		}
	}
	return plain, nil
}

// Export returns the configuration for a backup, with the credentials encrypted as they are on disk.
func (m *Monitor) Export() ([]DeviceConfig, error) {
	m.mu.Lock()
	devs := append([]DeviceConfig{}, m.devices...) // Save replaces the list and never changes a device in it
	m.mu.Unlock()
	return m.seal(devs)
}

// Import decrypts and checks the devices of a backup. It changes nothing: Save puts them into effect.
func (m *Monitor) Import(devs []DeviceConfig) ([]DeviceConfig, error) {
	if _, err := m.unseal(devs); err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for _, d := range devs {
		if d.ID != "" && ids[d.ID] {
			return nil, fmt.Errorf("duplicate device ID: %s", d.ID)
		}
		ids[d.ID] = true
	}
	return devs, validateDevices(devs)
}
