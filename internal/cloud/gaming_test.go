package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

type gamingProvisioner struct {
	*fakeProvisioner
	ready bool
}

func (p gamingProvisioner) GamingReady() bool { return p.ready }

func TestGamingOfferRequiresProvisioningCapability(t *testing.T) {
	s, api, _ := testService()
	_, err := s.Quote(context.Background(), 1, "fra", "vc2-1c-1gb", "", true)
	if !errors.Is(err, ErrGamingUnavailable) || api.creates != 0 {
		t.Fatalf("unsupported gaming quote: creates=%d err=%v", api.creates, err)
	}
}

func TestGamingChoiceSurvivesOfferConfirmationAndReplay(t *testing.T) {
	ctx := context.Background()
	s, _, provisioner := testService()
	s.Provisioner = gamingProvisioner{provisioner, true}
	offer, err := s.Quote(ctx, 1, "fra", "vc2-1c-1gb", "", true)
	if err != nil {
		t.Fatal(err)
	}
	op, err := s.Confirm(ctx, 1, offer.ID)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	var restored Operation
	if err := json.Unmarshal(body, &restored); err != nil || !restored.Offer.GamingEnabled {
		t.Fatalf("persisted operation lost gaming selection: %v", err)
	}
	s.Provisioner = gamingProvisioner{provisioner, false}
	if err := s.checkPurchaseOffer(ctx, restored.Offer); !errors.Is(err, ErrGamingUnavailable) {
		t.Fatalf("queued purchase ignored lost gaming capability: %v", err)
	}
}
