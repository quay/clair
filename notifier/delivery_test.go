package notifier

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	clairerror "github.com/quay/clair/v4/clair-error"
)

type failingDeliverer struct {
	err error
}

func (failingDeliverer) Name() string { return "failing" }

func (d failingDeliverer) Deliver(context.Context, uuid.UUID) error { return d.err }

func TestDeliveryFailed(t *testing.T) {
	ctx := t.Context()
	id := uuid.New()
	var failed bool
	s := &MockStore{
		SetDeliveredFailed_: func(_ context.Context, got uuid.UUID) error {
			if got != id {
				t.Errorf("got: %v, want: %v", got, id)
			}
			failed = true
			return nil
		},
	}
	d := NewDelivery(s, nil, failingDeliverer{
		err: &clairerror.ErrDeliveryFailed{E: errors.New("delivery failed")},
	}, 0)
	if err := d.do(ctx, id); err != nil {
		t.Errorf("got: %v, want: nil", err)
	}
	if !failed {
		t.Error("SetDeliveryFailed was not called")
	}
}
