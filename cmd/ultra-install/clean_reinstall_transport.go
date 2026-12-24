package main

import "errors"

// This binding is a preflight aid, not authorization: the caller must obtain
// independent approval and fresh observations, and must revalidate before use.
// Neither the scope digest nor this API proves either condition. It starts no SSH.
type cleanReinstallBoundPreflight struct {
	transport cleanReinstallSSHTransport
	target    cleanReinstallSSHTarget
	pin       string
}

func bindCleanReinstallPreflight(
	s cleanReinstallScope,
	observed cleanReinstallProtected,
	candidate, host string,
	jump bool,
	transport *cleanReinstallSSHTransport,
) (*cleanReinstallBoundPreflight, error) {
	if jump {
		return nil, errors.New("clean_reinstall_jump_unsupported")
	}
	canonical, err := s.canonicalTransport(observed, candidate)
	if err != nil {
		return nil, err
	}
	if transport == nil || transport.plan.Automation == nil || transport.physical == nil || transport.route == nil {
		return nil, errors.New("clean_reinstall_transport_configuration_invalid")
	}
	var endpoint *cleanReinstallSSHEndpoint
	for i := range canonical.Endpoints {
		if canonical.Endpoints[i].HostIdentity == host {
			endpoint = &canonical.Endpoints[i]
			break
		}
	}
	if endpoint == nil {
		return nil, errors.New("clean_reinstall_endpoint_not_planned")
	}
	role := ""
	for _, writer := range s.Writers {
		if writer.Identity == host {
			role = writer.Role
			break
		}
	}
	tr := *transport
	automation := *transport.plan.Automation
	tr.plan.Automation = &automation
	tr.plan.SSH.ManualUpdateDirectInterface = canonical.Interface
	tr.plan.SSH.ManualUpdateDirectSource = canonical.Source
	return &cleanReinstallBoundPreflight{
		transport: tr,
		target:    cleanReinstallSSHTarget{Role: role, Address: endpoint.Address, Identity: host},
		pin:       endpoint.Pin,
	}, nil
}

// approvePin must represent a separate out-of-band approval of this exact pin.
// A successful preflight is not proof of a live SSH host-key handshake.
func (b *cleanReinstallBoundPreflight) preflight(approvePin bool) error {
	if b == nil {
		return errors.New("clean_reinstall_transport_configuration_invalid")
	}
	_, err := b.transport.prepare(b.target, b.pin, approvePin)
	return err
}

func (*cleanReinstallBoundPreflight) ansibleArgs() (string, error) {
	return "", errors.New("clean_reinstall_ansible_pin_lifecycle_unsupported")
}
