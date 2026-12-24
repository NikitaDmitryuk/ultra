package installplan

import (
	"errors"

	"github.com/NikitaDmitryuk/ultra/internal/config"
)

// RequireExitPing resolves the operator's desired deployment policy, not a
// historical snapshot or the temporary publication state during replacement.
func RequireExitPing(p *InstallPlan) error {
	if p == nil {
		return errors.New("exit ping: deployment plan is required")
	}
	if (p.Features.ExitPing != nil && !*p.Features.ExitPing) || (p.Features.HappExitPing != nil && !*p.Features.HappExitPing) {
		return errors.New(
			"exit ping is mandatory: remove EXIT_PING_ENABLE/HAPP_EXIT_PING_ENABLE=false (or set both true) and configure HAPP_PROVIDER_ID before deployment",
		)
	}
	if p.Features.HappProviderID == nil || *p.Features.HappProviderID == "" {
		return errors.New("exit ping is mandatory: configure HAPP_PROVIDER_ID before deployment")
	}
	if err := (&config.Spec{Role: config.RoleBridge, ExitPing: true, HappExitPing: true, HappProviderID: *p.Features.HappProviderID}).ValidateExitPing(); err != nil {
		return err
	}
	enabled := true
	p.Features.ExitPing = &enabled
	p.Features.HappExitPing = &enabled
	return nil
}
