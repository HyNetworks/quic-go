package ackhandler

import (
	"github.com/apernet/quic-go/congestion"
	cgInternal "github.com/apernet/quic-go/internal/congestion"
	"github.com/apernet/quic-go/internal/monotime"
	"github.com/apernet/quic-go/internal/protocol"
)

// externalSendAlgorithm is a SendAlgorithm set with SetCongestionControl. The
// public interface reports more about a congestion event than SendAlgorithm does.
type externalSendAlgorithm interface {
	cgInternal.SendAlgorithm
	// OnPacketsLost replaces OnCongestionEvent and OnECNCongestionEvent.
	// lostBytes is 0 for ECN congestion events.
	OnPacketsLost(number protocol.PacketNumber, lostBytes, priorInFlight protocol.ByteCount)
}

var _ externalSendAlgorithm = &ccAdapter{}

type ccAdapter struct {
	CC            congestion.CongestionControl
	bytesInFlight *protocol.ByteCount // owned by the sentPacketHandler
}

func (a *ccAdapter) TimeUntilSend() monotime.Time {
	return a.CC.TimeUntilSend(congestion.ByteCount(*a.bytesInFlight))
}

func (a *ccAdapter) HasPacingBudget(now monotime.Time) bool {
	return a.CC.HasPacingBudget(now)
}

func (a *ccAdapter) OnPacketSent(sentTime monotime.Time, packetNumber protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool) {
	a.CC.OnPacketSent(sentTime, congestion.ByteCount(*a.bytesInFlight), congestion.PacketNumber(packetNumber), congestion.ByteCount(bytes), isRetransmittable)
}

func (a *ccAdapter) CanSend(bytesInFlight protocol.ByteCount) bool {
	return a.CC.CanSend(congestion.ByteCount(bytesInFlight))
}

func (a *ccAdapter) MaybeExitSlowStart() {
	a.CC.MaybeExitSlowStart()
}

func (a *ccAdapter) OnPacketAcked(number protocol.PacketNumber, ackedBytes protocol.ByteCount, priorInFlight protocol.ByteCount, eventTime monotime.Time) {
	a.CC.OnPacketAcked(congestion.PacketNumber(number), congestion.ByteCount(ackedBytes), congestion.ByteCount(priorInFlight), eventTime)
}

func (a *ccAdapter) OnPacketsLost(number protocol.PacketNumber, lostBytes, priorInFlight protocol.ByteCount) {
	a.CC.OnCongestionEvent(congestion.PacketNumber(number), congestion.ByteCount(lostBytes), congestion.ByteCount(priorInFlight))
}

// OnCongestionEvent and OnECNCongestionEvent are never called: the handler uses
// OnPacketsLost for external congestion controllers.
func (a *ccAdapter) OnCongestionEvent(protocol.PacketNumber) {}

func (a *ccAdapter) OnECNCongestionEvent(protocol.PacketNumber, int64, monotime.Time) {}

// OnSpuriousLoss is a no-op: the public congestion control interface has no
// hook for undoing a congestion event after a loss turns out to be spurious.
func (a *ccAdapter) OnSpuriousLoss(protocol.PacketNumber) {}

func (a *ccAdapter) SetMaxDatagramSize(size protocol.ByteCount) {
	a.CC.SetMaxDatagramSize(congestion.ByteCount(size))
}

func (a *ccAdapter) GetCongestionWindow() protocol.ByteCount {
	return protocol.ByteCount(a.CC.GetCongestionWindow())
}
