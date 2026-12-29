//! An identity in the application's storage: read, created once and never replaced, one for all who
//! open it together, and in a folder the file it always was.

use std::io;
use std::sync::{Barrier, Mutex};
use std::thread;

use coqui_peer::storage::{Access, Folder, Memory, Storage};
use coqui_peer_noise::{Error, Identity};
use zeroize::Zeroizing;

const NAME: &str = "identity.pem";

/// The body of a file [`Identity::open_or_create`] wrote: a throwaway key.
const FILE_BODY: &str = "MC4CAQAwBQYDK2VuBCIEIGOyRC0wwx+szYU0QF6bGK/4ij+lFFTYHIZRvbm3BIJC";
const FILE_ID: &str = "sha256:3abee4158981e0a5867f86cd39e1c6920e0763dfc47c450f70f412cf9f36f1cc";

/// The whole file, its armor assembled here so that no source file holds a key block.
fn file() -> String {
    let label = "PRIVATE KEY";
    format!("-----BEGIN {label}-----\n{FILE_BODY}\n-----END {label}-----\n")
}

/// Hands every call on, keeps what access a record was created with, and fails when told to.
#[derive(Default)]
struct Watched {
    records: Memory,
    created: Mutex<Vec<Access>>,
    fail_reads: bool,
    fail_creates: bool,
}

fn locked() -> io::Error {
    io::Error::new(io::ErrorKind::ResourceBusy, "the key store is locked")
}

impl Storage for Watched {
    fn read(&self, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        if self.fail_reads {
            return Err(locked());
        }
        self.records.read(name)
    }
    fn create(&self, name: &str, contents: &[u8], access: Access) -> io::Result<bool> {
        if self.fail_creates {
            return Err(locked());
        }
        self.created.lock().unwrap().push(access);
        self.records.create(name, contents, access)
    }
    fn replace(&self, _: &str, _: &[u8], _: Access) -> io::Result<()> {
        panic!("an identity is never replaced")
    }
    fn take(&self, _: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        panic!("an identity is never taken")
    }
    fn list(&self, section: &str) -> io::Result<Vec<String>> {
        self.records.list(section)
    }
}

#[test]
fn reading_finds_what_was_created_and_never_makes_one() {
    let storage = Watched::default();
    assert!(Identity::read(&storage, NAME).unwrap().is_none());
    assert!(storage.records.read(NAME).unwrap().is_none());

    let identity = Identity::generate().unwrap();
    assert!(identity.create(&storage, NAME).unwrap());
    let read = Identity::read(&storage, NAME).unwrap().unwrap();
    assert_eq!(read.peer_id(), identity.peer_id());
    assert_eq!(*storage.created.lock().unwrap(), [Access::OwnerOnly]);
}

#[test]
fn a_record_that_is_there_is_not_replaced_and_is_not_an_error() {
    let storage: &dyn Storage = &Watched::default();
    let first = Identity::generate().unwrap();
    assert!(first.create(storage, NAME).unwrap());
    let before = storage.read(NAME).unwrap();
    assert!(!Identity::generate().unwrap().create(storage, NAME).unwrap());
    assert_eq!(storage.read(NAME).unwrap(), before);
    let opened = Identity::open_or_create(storage, NAME).unwrap();
    assert_eq!(opened.peer_id(), first.peer_id());
}

#[test]
fn opening_makes_an_identity_once_for_its_owner_alone() {
    let storage = Watched::default();
    let made = Identity::open_or_create(&storage, "keys/identity.pem").unwrap();
    let again = Identity::open_or_create(&storage, "keys/identity.pem").unwrap();
    assert_eq!(again.peer_id(), made.peer_id());
    assert_eq!(*storage.created.lock().unwrap(), [Access::OwnerOnly]);
}

#[test]
fn concurrent_callers_open_one_identity() {
    const CALLERS: usize = 8;
    let directory = tempfile::tempdir().unwrap();
    let storages: [&dyn Storage; 2] = [&Memory::default(), &Folder::at(directory.path())];
    for storage in storages {
        let together = Barrier::new(CALLERS);
        let ids: Vec<_> = thread::scope(|scope| {
            let callers: Vec<_> = (0..CALLERS)
                .map(|_| {
                    scope.spawn(|| {
                        together.wait();
                        Identity::open_or_create(storage, NAME).unwrap().peer_id()
                    })
                })
                .collect();
            callers
                .into_iter()
                .map(|caller| caller.join().unwrap())
                .collect()
        });
        let kept = Identity::read(storage, NAME).unwrap().unwrap().peer_id();
        assert_eq!(ids, [kept; CALLERS]);
    }
}

#[test]
fn a_storages_error_reaches_the_caller_unchanged() {
    let reads = Watched {
        fail_reads: true,
        ..Watched::default()
    };
    let creates = Watched {
        fail_creates: true,
        ..Watched::default()
    };
    let identity = Identity::generate().unwrap();
    for error in [
        Identity::read(&reads, NAME).unwrap_err(),
        Identity::open_or_create(&reads, NAME).unwrap_err(),
        Identity::open_or_create(&creates, NAME).unwrap_err(),
        identity.create(&creates, NAME).unwrap_err(),
    ] {
        let Error::Io(error) = error else {
            panic!("not the storage's error: {error:?}")
        };
        assert_eq!(error.kind(), io::ErrorKind::ResourceBusy);
        assert_eq!(error.to_string(), "the key store is locked");
    }
}

#[test]
fn a_record_that_is_no_key_is_refused_and_left_as_it_is() {
    for record in [&b""[..], b"not a key", b"\xff\xfe"] {
        let storage = Memory::default();
        assert!(storage.create(NAME, record, Access::OwnerOnly).unwrap());
        assert!(matches!(Identity::read(&storage, NAME), Err(Error::Key)));
        assert!(matches!(
            Identity::open_or_create(&storage, NAME),
            Err(Error::Key)
        ));
        assert_eq!(storage.read(NAME).unwrap().unwrap()[..], *record);
    }
}

#[test]
fn an_identity_with_no_private_key_creates_no_record() {
    let storage = Memory::default();
    let public = *Identity::generate().unwrap().public_key();
    let identity = Identity::from_public_key(&public).unwrap();
    assert!(matches!(identity.create(&storage, NAME), Err(Error::Key)));
    assert!(storage.read(NAME).unwrap().is_none());
}

#[test]
fn a_folder_keeps_the_file_byte_for_byte() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(NAME);
    std::fs::write(&path, file()).unwrap();
    let (folder, name) = Folder::of_file(&path).unwrap();
    let read = Identity::read(&folder, &name).unwrap().unwrap();
    assert_eq!(read.peer_id().to_string(), FILE_ID);
    let opened = Identity::open_or_create(&folder, &name).unwrap();
    assert_eq!(opened.peer_id().to_string(), FILE_ID);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), file());

    let copy = directory.path().join("nested").join(NAME);
    assert!(opened.create(&folder, "nested/identity.pem").unwrap());
    assert_eq!(std::fs::read_to_string(&copy).unwrap(), file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&copy).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
