//! `Trust::Asked`: the host decides, after the proof, once per handshake.

mod support;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use coqui_peer::{Handshake as _, Method as _};
use coqui_peer_noise::{Admit, Error, Identity, KeyMaterial, Noise, Trust};
use support::{exchange, run};

type Calls = Arc<Mutex<Vec<(KeyMaterial, bool, Option<SocketAddr>)>>>;

struct Host {
    answer: bool,
    calls: Calls,
}

impl Admit for Host {
    fn admit(&self, key: &KeyMaterial, answering: bool, source: Option<SocketAddr>) -> bool {
        self.calls
            .lock()
            .unwrap()
            .push((key.clone(), answering, source));
        self.answer
    }
}

fn host(answer: bool) -> (Trust, Calls) {
    let calls = Calls::default();
    let trust = Trust::Asked(Arc::new(Host {
        answer,
        calls: calls.clone(),
    }));
    (trust, calls)
}

fn pair(dial: Trust, listen: Trust) -> (Identity, Identity, Noise, Noise) {
    let (client, server) = (Identity::generate().unwrap(), Identity::generate().unwrap());
    let dialing = Noise::builder()
        .identity(client.clone())
        .responders(dial)
        .build()
        .unwrap();
    let listening = Noise::builder()
        .identity(server.clone())
        .initiators(listen)
        .build()
        .unwrap();
    (client, server, dialing, listening)
}

#[test]
fn asked_admits_both_sides_and_is_called_once_each_with_the_role_and_the_source() {
    let ((dial, dialed), (listen, listened)) = (host(true), host(true));
    let (client, server, dialing, listening) = pair(dial, listen);
    let source: SocketAddr = "192.0.2.7:4000".parse().unwrap();
    let (mut a, mut b) = (
        dialing.initiate().unwrap(),
        listening.respond(Some(source)).unwrap(),
    );
    exchange(&mut a, &mut b).unwrap();
    assert_eq!(a.finish().unwrap().peer, server.peer_id());
    assert_eq!(b.finish().unwrap().peer, client.peer_id());

    let dialed = dialed.lock().unwrap();
    assert_eq!(*dialed, [(server.key_material(), false, None)]);
    let listened = listened.lock().unwrap();
    assert_eq!(*listened, [(client.key_material(), true, Some(source))]);
}

#[test]
fn asked_refuses_a_responder_and_the_dialer_sends_nothing_more() {
    let ((dial, dialed), (listen, listened)) = host_pair(false, true);
    let (_, _, dialing, listening) = pair(dial, listen);
    let (mut a, mut b) = (
        dialing.initiate().unwrap(),
        listening.respond(None).unwrap(),
    );
    b.receive(&a.transmit().unwrap().unwrap()).unwrap();
    let second = b.transmit().unwrap().unwrap();
    assert!(matches!(a.receive(&second), Err(Error::Untrusted)));
    assert!(matches!(a.transmit(), Err(Error::State)));
    assert_eq!(dialed.lock().unwrap().len(), 1);
    assert!(listened.lock().unwrap().is_empty());
}

#[test]
fn asked_refuses_an_initiator_after_its_proof_and_the_host_hears_the_stranger() {
    let ((dial, _), (listen, listened)) = host_pair(true, false);
    let (client, _, dialing, listening) = pair(dial, listen);
    let source: SocketAddr = "192.0.2.9:1".parse().unwrap();
    let (mut a, mut b) = (
        dialing.initiate().unwrap(),
        listening.respond(Some(source)).unwrap(),
    );
    assert!(matches!(exchange(&mut a, &mut b), Err(Error::Untrusted)));
    assert_eq!(
        *listened.lock().unwrap(),
        [(client.key_material(), true, Some(source))]
    );
    assert!(matches!(b.transmit(), Err(Error::State)));
}

#[test]
fn asked_is_never_called_for_a_key_whose_proof_failed() {
    // A third message with one flipped bit does not decrypt: the responder fails before it asks.
    let ((dial, _), (listen, listened)) = host_pair(true, true);
    let (_, _, dialing, listening) = pair(dial, listen);
    let (mut a, mut b) = (
        dialing.initiate().unwrap(),
        listening.respond(None).unwrap(),
    );
    b.receive(&a.transmit().unwrap().unwrap()).unwrap();
    a.receive(&b.transmit().unwrap().unwrap()).unwrap();
    let mut third = a.transmit().unwrap().unwrap();
    third[10] ^= 1;
    assert!(b.receive(&third).is_err());
    assert!(listened.lock().unwrap().is_empty());

    // The same for the dialer, with a damaged second message.
    let ((dial, dialed), (listen, _)) = host_pair(true, true);
    let (_, _, dialing, listening) = pair(dial, listen);
    let (mut a, mut b) = (
        dialing.initiate().unwrap(),
        listening.respond(None).unwrap(),
    );
    b.receive(&a.transmit().unwrap().unwrap()).unwrap();
    let mut second = b.transmit().unwrap().unwrap();
    second[40] ^= 1;
    assert!(a.receive(&second).is_err());
    assert!(dialed.lock().unwrap().is_empty());
}

#[test]
fn a_closure_is_a_trust_and_the_debug_text_names_no_key() {
    let seen = Arc::new(Mutex::new(0_u32));
    let counter = seen.clone();
    let dial = Trust::asked(move |_, answering, _| {
        assert!(!answering);
        *counter.lock().unwrap() += 1;
        true
    });
    let (listen, _) = host(true);
    let (_, _, dialing, listening) = pair(dial.clone(), listen);
    run(&dialing, &listening).unwrap();
    assert_eq!(*seen.lock().unwrap(), 1);
    assert_eq!(format!("{dial:?}"), r#"Asked("..")"#);
}

fn host_pair(dial: bool, listen: bool) -> ((Trust, Calls), (Trust, Calls)) {
    (host(dial), host(listen))
}
