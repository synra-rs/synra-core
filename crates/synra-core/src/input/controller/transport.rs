use super::{CONSENT_TIMEOUT, Client, Duration, Instant, Phase, Policy, timing::Timings};
use crate::input::{LEASE, wire};
use crate::{LinkError, PeerLink};

const SEND_PERIOD: Duration = Duration::from_micros(16_667);
const HEARTBEAT: Duration = Duration::from_millis(250);

pub(super) fn run(client: &Client, policy: &dyn Policy) -> Result<(), String> {
    client.current(policy)?;
    let snapshot = client.state.lock().clone();
    let mut link = policy.connect(snapshot.target)?;
    client.current(policy)?;
    link.set_read_timeout(Some(Duration::from_millis(100)));
    link.set_write_timeout(Some(LEASE));
    let open = wire::Open {
        control_id: snapshot.session,
        plugin_id: client.plugin.clone(),
    };
    wire::send(&mut link, wire::OPEN, &open)?;
    let result = exchange(client, policy, &mut link);
    // Best effort only; if the socket is gone, the receiving lease still releases independently.
    let _ = wire::send(&mut link, wire::CANCEL, &snapshot.session);
    result
}

fn exchange(client: &Client, policy: &dyn Policy, link: &mut PeerLink) -> Result<(), String> {
    let deadline = Instant::now() + CONSENT_TIMEOUT;
    let accepted = loop {
        client.current(policy)?;
        if Instant::now() >= deadline {
            return Err("consent timed out".to_owned());
        }
        match link.receive() {
            Err(LinkError::TimedOut) => continue,
            Err(error) => return Err(error.to_string()),
            Ok(envelope) if envelope.event.as_str() == wire::ACCEPT => {
                break wire::read::<wire::Accepted>(&envelope)?;
            }
            Ok(envelope) if envelope.event.as_str() == wire::ERROR => {
                return Err(wire::read::<String>(&envelope)?);
            }
            Ok(_) => return Err("unexpected input approval".to_owned()),
        }
    };
    client.current(policy)?;
    {
        let mut state = client.state.lock();
        if state.phase != Phase::Pending {
            return Err("session stopped".to_owned());
        }
        state.phase = Phase::Active;
    }
    let mut sequence = 0_u64;
    let mut timings = Timings::default();
    let mut heartbeat = Instant::now() + HEARTBEAT;
    while let Some(sample) = client.next_sample(heartbeat) {
        // Recheck the UI lease and authorization after every wait, before sending anything.
        client.current(policy)?;
        // The page may have renewed its lease while we waited on the previous expiry.
        if sample.commands.is_empty() && sample.at < heartbeat {
            continue;
        }
        sequence = sequence
            .checked_add(1)
            .ok_or_else(|| "input sequence exhausted".to_owned())?;
        let packet = wire::Packet {
            session: accepted.session,
            generation: accepted.generation,
            sequence,
            commands: sample.commands,
        };
        // Count the ACK wait toward the period. A late ACK never earns catch-up packets.
        let next_slot = Instant::now() + SEND_PERIOD;
        wire::send(link, wire::PACKET, &packet)?;
        let deadline = Instant::now() + Duration::from_millis(750);
        loop {
            client.current(policy)?;
            if Instant::now() >= deadline {
                return Err("input execution acknowledgement timed out".to_owned());
            }
            match link.receive() {
                Err(LinkError::TimedOut) => continue,
                Err(error) => return Err(error.to_string()),
                Ok(envelope)
                    if envelope.event.as_str() == wire::ACK
                        && wire::read::<u64>(&envelope)? == sequence =>
                {
                    break;
                }
                Ok(envelope) if envelope.event.as_str() == wire::ERROR => {
                    return Err(wire::read::<String>(&envelope)?);
                }
                Ok(_) => return Err("unexpected input acknowledgement".to_owned()),
            }
        }
        timings.acknowledge(client, sequence, sample.at, sample.ids, &packet.commands);
        heartbeat = Instant::now() + HEARTBEAT;
        // Short frame deadlines need the precision of thread sleep on Windows. Only idle
        // waits use the condition variable, which can round a 17 ms wait up to 31 ms.
        if let Some(remaining) = next_slot.checked_duration_since(Instant::now()) {
            std::thread::sleep(remaining);
        }
    }
    Ok(())
}
