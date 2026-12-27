# The kept state

This document describes which of the Tor client's files `src/state/` keeps
between runs, and how it prunes them.

## Why one sealed file

The goal is the smallest forensic footprint the system allows. What a Tor
client leaves on a machine can later show that an application ran, when
and how often. Out of the box, the Tor client keeps its state and cache in
the user's folders, including a directory database whose dates show, to
the hour, which consensuses it fetched over about a week, and a history of
its circuit build times. Keeping nothing at all would mean a cold start,
which is slower, and new guards on every run, which Tor's design argues
against (a client that keeps its guards is harder to observe over time).

So the working files live in memory where possible and are removed when
the session ends, and only one file is kept. It holds only what the next start
needs, with every date but one pruned from its directory: what Tor needs for a
warm start and, of an automatic session, the way that worked last and the
bridges the Tor Project gave. It
is sealed, padded, dated to a fixed time wherever a program can set the
date, kept where backups commonly leave it out, and overwritten when it
is discarded or replaced. This reduces the footprint; it does not remove
it. What remains is listed under
[What the sealing protects, and what it does not](#what-the-sealing-protects-and-what-it-does-not).

This description holds for the release of the Tor client that the
guide's [Building](GUIDE.md#building) section names, and rests on the
source of its `tor-dirmgr`, `tor-guardmgr`, `tor-circmgr`, `tor-persist`,
`tor-hsservice` and `arti-client` crates.

## The state file

### Location

The state is one file, `tor-state`, in a folder named after the
application in the user's cache folder, which backups commonly leave out:

| System | Path |
|--------|------|
| macOS | `~/Library/Caches/<application>/tor-state`, where `HOME` is set to an absolute path |
| Linux and other Unix systems | `$XDG_CACHE_HOME/<application>/tor-state`, where `XDG_CACHE_HOME` is set to an absolute path, and `~/.cache/<application>/tor-state` otherwise, where `HOME` is |
| Windows | `%LOCALAPPDATA%\<application>\tor-state`, where `LOCALAPPDATA` is set to an absolute path: the user's own folder on this machine, which does not roam |

An environment variable is used only if it holds an absolute path: a
relative one would point into whatever folder the application happens to
run in. If none does, no state is kept.

An application can name another folder with `Config::state_folder`, such
as one its host gives it: the state is then kept in
`<folder>/<application>/tor-state`, under the same rules as in the cache
folder. The path must be absolute, and on Windows a path on a drive; with
any other path `Session::new` fails. The folder is created if it is
missing, as the cache folder is. `purge_in(folder, application)` purges
it, as `purge` purges the default location.

A session on a private Tor network, which the `private-network` feature
provides for testing, keeps its state under `<application>.private-`
followed by the first eight hexadecimal digits of its first authority's
identity in place of `<application>`, so it never replaces the public
network's state or that of a private network with another first
authority. If that name is longer than a folder's name may be, nothing is
kept. `purge` and `purge_in` with the application's name leave that
folder as it is; give them the name with its suffix to purge it.

`<application>` is the name given to `Config::new`, in lower case. It must be a plain
file name on every system, so that a name valid on one is valid on all:
letters, digits, `-`, `_` and `.`, at most 64 bytes, not starting with a
dot (which would hide it) or ending with one (which Windows drops), and
not a name Windows reserves for a device (`CON`, `PRN`, `AUX`, `NUL`,
`COM0` to `COM9` and `LPT0` to `LPT9`, in any letter case and with any
extension). With any other name `Session::new` and `purge` fail with
`io::ErrorKind::InvalidInput`, and nothing is touched. With
`Keep::Nothing` nothing is read or written, and the folder is not
created.

The folder is created so that only the user may enter it (mode `0700`),
and so is each parent folder that has to be created with it, such as the
cache folder on a system that has none yet. It is used only if it is a
real folder, not a link, that only its owner may enter and that this
user owns. Any other folder is left alone: nothing is read, written or
removed in it. The file is private to the user (mode `0600`), and only a
regular file is read. A link in its place is not followed: the path is
checked before opening and the opened file after, on every system, and
on Linux, Android, Apple's systems, the BSDs and Windows the open call
itself refuses a link. The folder is removed when it is left empty, by a run that kept
nothing and by `purge`, which also wipes the kept onion keys.

A session that is asked to keep its state but cannot on this run reports
`Event::StateNotKept`, and reads, writes and wipes nothing. This happens
when no folder is known for the state or its parent cannot be created,
when the folder is not private to the user, and when it cannot be locked
(on a file system without locks, for example). A machine that nothing
identifies is no reason: the key is then derived without it
([The key](#the-key)). A session that found a kept state it could not read
reports the same event once its client has started, and seals nothing over
that state.

On Windows the permissions are not read, since safe code cannot read
them: the folder and the file inherit those of the folder they are
created in. In the default location that is `%LOCALAPPDATA%`, which
Windows reserves for the user, the system and its administrators. In a
folder named with `Config::state_folder` they are that folder's, which
the crate does not check: the application must name a folder that others
cannot enter. A folder that is a link or a junction is left alone, as on
Unix.

### Dates

The dates a program can set (the last access and last modification of the
file and of the folder, and on Windows their creation too) are set to the
start of 2001. They are set again whenever something moves them: after
the file is put in place, after it is read if reading moved its access
date, and after anything is created, listed or removed in the folder.

The dates the system sets itself remain, and anyone who can list the
folder can read them without the key:

- The time of the last metadata change of the file and of the folder
  (`ctime`) cannot be set, and setting the other dates moves it to that
  moment. The file's `ctime` shows when a session last sealed the state,
  or last read it if reading moved its access date; the folder's, when a
  session last started or ended.
- On Windows, NTFS keeps a last-change time too, like `ctime`, which no
  program sets through the standard library.
- The creation time, on Unix file systems that record one and do not
  reset it along with the modification time (ext4, btrfs and XFS on
  Linux), shows when the state was last sealed, since each seal creates a
  new file; the folder's creation time shows when the state was first
  kept.
- The parent folder, the user's cache folder, is not re-dated: its
  modification time moves when the state's folder is created or removed in
  it, for example by a run that keeps nothing.
- Between a read that moves a date and the re-dating after it, the moved
  date stands for a moment; a run killed in that moment leaves it.

### When it is read and written

- **When the client starts**, the first time a session needs it, and for a
  client that follows a change of way in a new working folder, the file is
  read, opened and unpacked into the session's working folder, where
  the Tor client looks for each file. It is read with the folder held (see
  below), so no other run can replace it while it is half read.
  - A file that is read but cannot be unsealed, or holds anything other
    than what this crate writes, is left exactly as it is, and the client
    starts cold.
    The state may not be at fault: the clock, from which the week of the
    key is taken, or the user information in the environment may be.
  - A file the system will not let this run read at all, because its
    folder cannot be held within ten seconds, the file cannot be opened
    (its permissions changed, for example), or reading it fails, shows
    nothing about what it holds. It is never discarded or sealed over by this run, even once a
    start from nothing works: the run keeps nothing, and the session
    reports `Event::StateNotKept` once the client has started.
  - If the Tor client itself fails to start with a state that opened, the
    working folder is emptied and it starts once more from nothing. A way
    that is left because it leads nowhere is no such failure: the state is
    kept, and the next way starts from it.
  - Either way, the state is discarded only once a start from nothing has
    succeeded, which shows the state was what failed, and
    `Event::StateDiscarded` reports it. If that start fails too, the state
    was not the cause (the Tor network may be unreachable, for example),
    and it is kept for the next run: if it were wiped, anyone who could
    block one start could force new guards to be chosen. The same applies
    if that start is cut short. A network that is blocked for the first
    of the two starts and open for the second still costs the state.
- **While the client runs**, without any call: about a minute after the client
  can build circuits, once the Tor client has written its guards; a minute and a
  half after each consensus the Tor client accepts, once the microdescriptors it
  lists have arrived; and whenever the guards change, checked every ten minutes.
  It is also sealed as soon as the Tor Project has given an automatic session
  bridges, before one of them has worked; when a client is left for another way
  and its folder cannot serve the next; and when the network turns out to
  require what the build lacks. What would be sealed is compared with what was
  sealed last, and nothing is written if it has not changed. A seal that fails
  keeps the previous one and is retried at the next of these moments. Nothing is
  sealed, while the client runs or when the session ends, if the state found at
  startup failed and no start from nothing has yet succeeded: until one has,
  nothing shows that the kept state was at fault, so it is not overwritten. A
  process that runs for weeks and is killed starts warm, losing at most the
  minutes since the last change, and its state belongs to the week it was last
  sealed in, not the week it started in.
- **When the session ends**, the state is sealed once more, as while the
  client ran, and then the working folder is removed. `Session::stop` and
  `Session::close` end the client's tasks immediately, wherever they are
  waiting, so the client has stopped before the last seal; the guards are
  then those the Tor client last wrote, at most a minute old. If a task has
  not stopped within half a second, nothing more is sealed, the last seal is
  kept, and `Session::close` fails.
- **How a state is written**: what is worth keeping (see below) is pruned,
  packed and sealed, then written to a new file in the same folder, named
  `.tor-state-` followed by sixteen random hexadecimal digits taken from
  the system's random source (if there is none, nothing is written). The
  file is flushed to disk and renamed over `tor-state`, so the state file
  is either complete or absent. Once the new file is in place, the folder
  itself is flushed to disk on Unix, and then the replaced file is
  overwritten. Until the folder is flushed, a power loss could leave the
  name pointing at the replaced file, and overwriting that first would
  leave nothing. Where the folder cannot be flushed, as on Windows, which
  has no call for it, the replaced state is overwritten anyway.
  - The kept onion keys are written the same way, under the same kind of
    temporary name, with one exception: a replaced file of keys, whose
    loss cannot be undone, is not overwritten where the folder cannot be
    flushed to disk, and so never on Windows.
  - A temporary file of this kind older than ten minutes was left by a run
    that crashed while writing, and the next run wipes it. That run also
    removes the empty file (`.` followed by sixteen hexadecimal digits)
    that the check of the folder's owner creates and removes, if a run
    ended in between.
- **The guards are sealed as the Tor client last wrote them.** The Tor
  client writes its guard set when its circuit manager starts, once a
  minute after that, and when the circuit manager is dropped, and offers
  no call to write it on demand. A seal therefore holds the guards as of
  up to a minute earlier; a run shorter than its first seal may keep none,
  and the next run chooses its own.
- **The directory is read from a copy.** SQLite copies the database the
  Tor client writes, as it stands at one moment and opened read-only, into
  the working folder (`VACUUM INTO`). The copy is pruned, compacted and
  then removed, overwritten first if the working folder is on disk. The
  database the Tor client writes is never modified, so a seal can be made
  while the Tor client runs. The database may have been unsealed from a
  kept state, which anyone who can write the user's files could have
  crafted, so SQLite is told to trust nothing in its schema, runs none of
  its triggers, reads none of its views, and is stopped after two minutes,
  for the copy and for the pruning separately.
- **The folder is held** with a lock while any run reads, puts in place,
  wipes or cleans up a file in it. A run waits at most ten seconds for
  another to release it, and otherwise keeps nothing on that run, or
  leaves the state as it was. This way no run wipes a file that
  another run is renaming into place, mistaking it for a crash leftover.
  Windows cannot lock a folder, so there a file in it, `lock`, is locked
  instead and kept with the state. The folder counts as empty when
  nothing else is in it, and the lock file is removed only by a run that
  has it open alone, as it closes it, so no other run can take it in
  between.
- **On Windows a single rename is tried first.** If Windows refuses to
  replace the file that way, as it refuses to replace any open file, the
  old file is moved aside as `.replaced-` followed by its name, then
  wiped once the new one is in place, or only removed if it is a file of
  keys. A run that ends between the two moves loses nothing: the next run
  that holds the folder moves the set-aside file back if nothing has its
  name, and wipes it only if something does.
- **Wiping** a file overwrites it with random bytes before removing it, or
  with zeros if the system provides no random bytes. A discarded state is
  overwritten through the handle it was read from, and removed only if it
  is shown, with the folder held, to still be the file of that name: by
  its device and inode on Unix, and on Windows, where safe code has no way
  to identify a file, by its length and first 32 bytes. A newer state
  another run has put in its place is left alone. A file larger than any
  state, 64 MiB, is removed without being overwritten, and a failed
  overwrite is not reported.
- **`purge`** wipes the file and removes the folder, without creating
  either. It also wipes the files being written that a crash left and,
  on Windows, the files moved aside, whatever their age, so no later run
  can move one back. A file that cannot be opened or overwritten, such as
  a read-only one, is removed all the same where the system allows it,
  and the purge reports the error.

### Format

All numbers are unsigned and big-endian.

| Bytes | What |
|-------|------|
| 12 | A nonce, from the system's random source, new for each file |
| the rest | The sealed contents, and the 16 bytes of their tag |

The file is sealed with ChaCha20-Poly1305 and no associated data. Once
opened, the contents are:

| Bytes | What |
|-------|------|
| 19 | `underneath-state-1` and a NUL, which only the right key reveals |
| 8 | The length of what follows, compressed |
| that length | The packed files, compressed as raw DEFLATE (RFC 1951), with no zlib or gzip header |
| the rest | Zeros, so that the whole file is a multiple of 64 KiB |

The packed files are a sequence of records, followed by a zero byte:

| Bytes | What |
|-------|------|
| 1 | The kind: 1, the directory database; 2, a consensus document; 3, the guard set; 4, the vanguard sets; 5, a kept onion key, in the file of those; 6, the way to the Tor network that worked last; 7, the bridges the Tor Project gave |
| 2 | The length of the name |
| that length | The name, in UTF-8: the document's file name for kind 2, the name the application keeps the key by for kind 5, and empty for the others |
| 8 | The length of the data |
| that length | The file's bytes |

Nothing in the file is in the clear: no name, version, length or date.
Its size reveals only how many multiples of 64 KiB it fills.

Reading is bounded so that a file this crate did not write cannot exhaust
memory: at most 64 MiB is read and at most 128 MiB unpacked, with at
most 64 records, and a misplaced record or end marker rejects the whole
file. Nothing beyond those sizes and that count is written either: what
could not be read back is not sealed, and so at most 64 onion keys are
kept. A record is restored only where its kind says:
the database as `cache/dir.sqlite3`, a document under `cache/dir_blobs/`
and only under a plain name, the guard and vanguard sets in
`state/state/`, the way as `way`, if it is 33 bytes long, and the bridges
the Tor Project gave as `given`, if no longer than 64 KiB.
With `Keep::StateWithNewGuards` the guard and vanguard
sets are not restored, and the run keeps the new ones.

### The key

The key is derived with HKDF-SHA256:

- **salt:** `underneath tor state, format 1`;
- **input keying material:** the parts of the identity below, each
  written as its length in 8 bytes followed by the part itself;
- **info:** the week the file was written in, as 8 bytes: the seconds
  since 1970 divided by 604,800.

The identity is the one the crate detects, unless the application gives
one with `Config::identity`.

The detected identity has these parts, in this order:

1. the application's name;
2. the user's name, from the first of `USER`, `USERNAME` and `LOGNAME`
   that is set and not empty, or nothing;
3. the owner of the state's folder, as its 4-byte user id, read from the
   folder while it is held, or 4 zero bytes on Windows, where safe code
   cannot read it;
4. the machine's identifier: the first of the sources below that answers,
   or nothing, a part of length zero, if none does;
5. on Linux, the hardware's UUID, from `/sys/class/dmi/id/product_uuid`,
   if this user may read it, which on most systems only the superuser
   may; otherwise there is no fifth part.

The sources of the machine's identifier, tried in order:

| System | Sources |
|--------|---------|
| macOS | the hardware's UUID, through the system's interface (`gethostuuid`); then the `IOPlatformUUID` that `/usr/sbin/ioreg` prints |
| Windows | the `MachineGuid` that Windows creates at installation, read from the registry through the system's interface; then the same value as `C:\Windows\System32\reg.exe` prints it |
| FreeBSD and DragonFly | `/etc/hostid`; then the hardware's UUID, as `/bin/kenv -q smbios.system.uuid` prints it |
| OpenBSD | the hardware's UUID, as `/sbin/sysctl -n hw.uuid` prints it |
| NetBSD | the hardware's UUID, as `/sbin/sysctl -n machdep.dmi.system-uuid` prints it, which only the superuser may read on most systems |
| Linux and every other system | the first of systemd's `/etc/machine-id` and `/var/lib/dbus/machine-id` that holds one |

A sandboxed session (`Config::sandboxed`, and every session on iOS,
tvOS, watchOS and visionOS) runs no program, and skips the sources that
are programs. Each value is trimmed of white space at both ends. A file
that is missing, unreadable, empty or holds `uninitialized`, as on a
system booting for the first time, gives nothing, and so does a program
that cannot be run or fails; the next source is tried. A program is run
with an empty environment (on Windows, `SystemRoot` alone, set to
`C:\Windows`) and no input, given five seconds, and read for at most
64 KiB. `reg.exe` is run only if the environment's `SystemRoot` says the
system folder is `C:\Windows`: safe code can neither ask Windows for its
folder nor check who may write to a folder, and a folder named by the
environment may belong to anyone.

The machine is identified once per process for sandboxed sessions and
once for the others, so no program runs a second time, and every session
of either kind gets the same answer. Detection never fails: a source that
does not answer is left out, and the identity is made of what remains.
A run that cannot reach a source that answered before derives another
key, which opens nothing kept: the Tor state then starts afresh and is
discarded once a start from nothing works, and kept onion keys cannot be
read until the source answers again. The system's interfaces on macOS
and Windows answer in a sandbox too, but a sandboxed session on a system
where only a program answers derives another key than a session that is
not sandboxed.

An identity the application gives replaces the detected one whole. It
has three parts:

1. the application's name;
2. the constant `underneath: an identity the application gives`, so that
   no detected identity is ever the same bytes;
3. the bytes the application gave, 16 to 1024 of them.

The user's name, the folder's owner, the machine and the folder's
location are then no part of the key: the same identity and application
open the kept state, until it expires, and the kept onion keys, on any
run and any machine. The crate clears its copies of the given identity
from memory when the last configuration and session that hold it are
dropped.

A file is opened with the key for the current week, then for each of the
four weeks before it, and finally for the week after, whichever opens it
first. The week after covers a state sealed in the first moments of a
week and read by a clock slightly behind the one that sealed it. A state
that has not been written for about a month opens with none of these keys,
and so expires. Each run that keeps the state seals it again under the
current week's key.

A state stops opening when any part of the identity changes: with the
detected identity, the user's name in the environment, as under some
schedulers and containers, the owner of the folder, or what identifies
the machine, as on a reinstalled system or when a source starts or stops
answering; with a given identity, that identity. A clone of a system
keeps its identifiers, and opens what the original kept. The next run
then starts cold with new guards, and the state is discarded once that
start has succeeded.

### What the sealing protects, and what it does not

The sealing is obfuscation with expiry, not secrecy. No key is stored, but
every input to it is on the same machine or can be guessed: someone who
can read the user's files can derive the key and, by trying one week after
another, learn the week the file was written in. What it does provide is a
file that cannot be read by accident or at a glance, that says nothing
about itself, that does not open as a bare copy for another user or on a
machine with other identifiers, and that expires on its own. On a
system where no source of the machine's identity answers, the key has no
machine part, so a copy opens on another such system for the same
application, user name and user id. Nothing more: the application's
name, the user's name and id, and the machine's identifiers can each be
read by any account on the machine, so anyone who has the file and knows
where it came from can derive its key. The seal hides the state from no
one who can read the user's files. An identity the application gives,
kept as a secret where others cannot read it, such as the platform's key
store, makes the key as secret as that identity.

The file's existence still shows that the application was used on the
machine, and its size, in multiples of 64 KiB, roughly how much it holds.
The dates the system sets itself show when, as listed under
[Dates](#dates). Overwriting a file before removing it does not reach
every copy the system may have made: on a solid-state drive, on a
copy-on-write file system, in a snapshot or in swap.

Where no in-memory folder is available, as on macOS and Windows, the Tor
client's working files are in the temporary folder on disk while the
session runs, exactly as the Tor client writes them, and so are the copies
of the directory database that a seal prunes. Each is overwritten before
it is removed: the copies at the end of each seal, and the working files
when the session ends normally, or during the next run's clean-up after
one that did not. The overwriting at the end of a session visits at most
4096 files and folders, eight folders deep, and overwrites no file larger
than 64 MiB; anything beyond that is removed without being overwritten. A
run that is killed leaves its working files on disk in the clear, readable
by the user, until the same user runs the same application again. Nothing
is overwritten in an in-memory folder (tmpfs or ramfs).

A file the Tor client removes itself while the session runs is removed
without being overwritten, such as a directory document once it expires, a
state file once it is obsolete, the folder of an onion service's instance
that has expired, a file its publisher writes for a moment, or an onion
service's replay log of an introduction point it no longer uses or, with
proof of work, of a seed once it expires.

A run looks for working folders that earlier runs left in every place it
could use, whether or not it uses that place now: each in-memory folder,
room or not, and the temporary folder. A folder in a place it no longer
knows of, such as a temporary folder that the environment named
differently for an earlier run, is not found. A session whose
application names the base with `Config::working_folder` makes its
working folder there and looks for those of earlier runs there alone:
the base must exist already, and a folder left in another base, as by a
run before the application named this one, stays until a run looks there
again. On Windows no permissions are read, so the working folder has
those it inherits from its base, which the application must choose so
that others cannot enter it. A working folder left by a
previous run is removed only if it is shown to be the crate's: it must
be in a folder with the name the crate gives such folders, private to
the user, with everything in it in the shape the crate creates (a folder
of sixteen hexadecimal digits beside a lock file of that name followed
by `.lock`, which is an empty regular file that can be locked, or with
no lock beside it at all, as after a cleaner of temporary files removed
it); it must hold nothing but the folders the Tor client is given,
`cache`, `state` and `admitted`, and the crate's own files `way` and
`given`; and no run may hold its lock or the
folder's own lock. Anything else is left as it is.

For a state no one can read, use full-disk encryption, or keep nothing
(`Keep::Nothing`).

## Kept onion keys

An application that listens on an onion address across runs keeps the
address's key with `keep_onion_key(label)`. The keys are kept in a second
file, `onion-keys`, beside `tor-state` in the same folder, under the same
rules for the folder and the file. They are sealed the same way and with
the same identity, but with a fixed `info` of eight `0xff` bytes, a week
that never comes: the keys do not expire, and no key for the Tor state
opens them. The file holds each key as the 64 bytes of an expanded
ed25519 key under the label the application gave it, which is no more in
the clear than anything else in the file. Only the secret is kept: the
clients the address admits and its defences are the application's to keep.

Unlike the Tor state, a file of keys that cannot be opened is never
discarded, because the addresses its keys own would be lost with it. Only
a missing file means there are no keys. A file that exists but cannot be
read, for any reason, or anything else under its name, is an error, as
is one that does not open: nothing is written over it, and no new key
is created in place of one it may hold. The application gets the error,
and the file is left as it is until `purge` wipes it or the application
moves the key elsewhere. `wipe_onion_key(label)` rewrites the file
without that key, and wipes the file when it removes the last key. The
replaced file is overwritten once the folder has been flushed to disk, and
so not on Windows, as described [above](#when-it-is-read-and-written).
A file the system will not let this run open, as one whose permissions
deny the user, is an error of the system's own kind, such as
`io::ErrorKind::PermissionDenied`; one that does not open with this
session's identity, or anything other than a file under its name, is
`io::ErrorKind::InvalidData`. With `Keep::Nothing` no key is kept, and
asking for one is an error; the same applies on a private network.

The file lasts only as long as its location and its key. The cache folder
may be emptied by the system, a cleaner or the user, and backups commonly
leave it out. Once the file is gone there are no kept keys: the next
`keep_onion_key(label)` creates a new key, and the old address is lost for
good. The file stops opening, which is an error and never leads to a new
key, when part of the identity changes: with the detected identity, the
user's name in the environment, the folder's owner, or what identifies
the machine, as on a reinstalled system or another machine; with a given
identity, that identity. For an address that must last, or one moved to
another machine, write the key out with `OnionKey::write_service_dir`,
keep the folder it creates somewhere safe, and read it back with
`OnionKey::read_service_dir`. A key kept under an identity the
application gives opens with that identity wherever its folder is
copied.

The sealing protects the keys as described above, without the expiry:
someone who can read the user's files can open the keys and listen on
their addresses. For a key no one else can read, use full-disk
encryption, or keep the key in the application's own store and give it
to the session from memory.

## What is kept, and why

Keep exactly what lets the Tor client start warm, and nothing that records
when the application ran before. Any step that goes wrong costs only a
cold start.

## What the Tor client writes

| File | Contents | Kept |
|------|----------|------|
| `dir.sqlite3` | Directory database, see below | Pruned, then stored as a compact copy |
| `dir_blobs/` | Consensus documents, one file each | Only the kept consensus's file is stored |
| `state/guards.json` | Guard set. The Tor client randomises its dates by about 12 days. Before a client starts with bridges, the crate removes those now given at another address or by another transport than before, and changes nothing else. | Stored as it is |
| `state/vanguards.json` | Vanguard sets, for onion services. Written because the crate builds the Tor client's `vanguards` feature. | Stored unchanged |
| `way` | Written by the crate in an automatic session: a byte for the way that worked, and the SHA-256 digest of the bridges given. | Stored unchanged |
| `given` | Written by the crate in an automatic session that the Tor Project has given bridges: their lines, in the order to try them in. They are kept even if the session never reached Tor, and are tried before the Tor Project is asked again. | Stored unchanged |
| `state/circuit_timeouts.json` | Histogram of this user's circuit build times | Not stored |
| `dir.lock`, `state/state.lock`, SQLite journal files | Locks and transient files | Not stored |
| `pt_state/`, and the onion services' state folders | Pluggable transports' working state, and the replay logs and introduction points of onion services | Not stored |

Beside them, the working folder holds `admitted/`, an empty folder the
crate makes when an onion address is kept from being published, from
which the Tor client reads the clients it admits: none. It is not
stored.

The paths are as the Tor client names them, under its cache folder and its state
folder; `way` and `given` are in the working folder itself. In the working
folder those two are `cache/` and `state/`, so the guard set is at
`state/state/guards.json`.

Storing works from an allowlist: only the files listed above as stored are
packed. Anything else, including files a future release of the client
adds, is dropped until it has been reviewed. The Tor client keeps no key
store on disk: its key store is held in memory only, so the client
authorization keys and onion service keys it is given stay there. If a key
store folder appears, the allowlist drops it.

## What the Tor client reads at startup

- The microdescriptor consensus with the latest `valid_until`, whether or
  not it is marked pending. The Tor client still uses a consensus up to 3
  days after its `valid_until` and up to 1 day before its `valid_after`.
- The authority certificates named by that consensus's signatures, looked
  up by their key digests.
- The microdescriptors that consensus lists, looked up by digest.
- The single `ProtocolStatus` row, early, to tell whether this release
  of the client is obsolete.
- The latest consensus not marked pending, for its digest, so it can ask
  for a diff instead of a whole new consensus.

## Timestamps in the database

| Column | Value the Tor client writes | User history? |
|--------|-------------------|---------------|
| `Consensuses.valid_after`, `fresh_until`, `valid_until` | The consensus's own times | Only through older rows |
| `ExtDocs.created` | Wall-clock time of the download, to the second | Yes. Set to the consensus's `valid_after` before storing. The Tor client never reads it. |
| `ExtDocs.expires` | `valid_until` plus 4 days | Only through older rows |
| `Microdescs.last_listed` | `valid_after` of the latest consensus that listed it, pending or not | Yes, for rows from older consensuses, and from a newer one still being fetched. Set to the kept consensus's `valid_after` before storing. |
| `Authcerts.published`, `expires` | The certificate's own times | No |
| `ProtocolStatus.date` | `valid_after` of the newest consensus the Tor client has checked | Yes, where a newer one was being fetched. Set to the kept consensus's `valid_after` before storing. |

On its own schedule, the Tor client keeps microdescriptors for 7 days
after they were last listed and consensuses for 2 days after they expire.
Until pruned, the database therefore shows, to the hour, which consensuses
the client fetched over roughly the past week, which is when the
application ran.

## Pruning

Pruning is done on a copy of the database that SQLite makes as it stands
at one moment, while the Tor client may be writing to it, never on the
database itself, and before the compact copy is made. A copy with a table,
or a column, that is not in the schema the steps below were reviewed
against, or with any trigger or view, which that schema has none of, is
not pruned or kept at all: what it holds has not been judged, and a
trigger copied into the directory the Tor client runs on would fire there.
The statements of the copy are given two minutes, and those of the pruning
two minutes of their own, however long any pause between them.

1. **Consensuses.** Keep one row: the newest microdescriptor consensus
   that is not pending and that the Tor client would still use after it
   ends, up to 3 days after its `valid_until`. Consensuses that are not
   yet valid need not be considered: every consensus was valid when the
   Tor client fetched it. Delete every other row, pending ones included.
   If none qualifies, store no directory data at all; the guard and
   vanguard files are still stored.
2. **Consensus documents.** Delete the `ExtDocs` rows the kept consensus
   does not reference. Set the kept row's `created` to the consensus's
   `valid_after`. Of the files in `dir_blobs/`, only the kept consensus's
   is packed; the others are removed with the working folder.
3. **Microdescriptors.** Delete every row whose `last_listed` is earlier
   than the kept consensus's `valid_after`. When the Tor client accepts a
   consensus it marks every microdescriptor that consensus lists with that
   consensus's `valid_after`, so what remains is the listed set, without
   parsing the consensus. A newer consensus that the Tor client was still
   fetching when the state was sealed marks the microdescriptors it lists
   with its own, later hour, and adds those that only it lists, so set
   `last_listed` of every remaining row to the kept consensus's
   `valid_after`, leaving a single timestamp. The rows that only the newer
   consensus lists stay, without a date of their own.
4. **Authority certificates.** Delete expired ones. The rest are public,
   and their dates are the authorities', not the user's.
5. **Router and bridge descriptors.** Delete all rows. The Tor client this
   crate builds does not use router descriptors. It does use bridge
   descriptors with bridges, but they are not kept: they identify the
   bridges, and they are fetched again when the next run starts. The guard
   set, including any bridges, is kept.
6. **Protocol status.** Set the one row's `date` to the kept consensus's
   `valid_after`: the Tor client dates it by the newest consensus it has
   checked, which may be one it was still fetching. `TorSchemaMeta` is
   kept as it is.
7. **Compact copy.** `VACUUM INTO` a new file. Rows deleted above leave
   nothing behind in free space, and the copy's internal write counters
   start fresh.

After this, the stored directory reveals one time: the `valid_after` hour
of the consensus in use at the last run. The guard and vanguard sets,
stored beside it, carry the dates the Tor client keeps for each
guard, which it randomises.

## Tests

- Offline, on the Tor client's schema with purpose-made rows
  (`src/state/prune.rs`): after pruning there is exactly one consensus row
  and one document row, whose file is the one selected for packing; no
  microdescriptor listed before that consensus; a single date on the
  remaining microdescriptors and on the protocol status; no expired
  certificates; and no router or bridge descriptors.
- Offline (`src/state/mod.rs`):
  - a file is re-dated once it is in place and after it is read;
  - a replaced file is overwritten, and only once the folder is on disk;
  - a clean-up and a restore wait for a file being put in place;
  - a file moved aside and not replaced is put back;
  - a discard leaves a newer state alone;
  - a state that does not open is left as it is until a start from
    nothing succeeds, and is kept if a start from nothing fails too;
  - the week after is tried, and a state still expires;
  - a state that has not changed is not sealed again;
  - a state is not sealed into a folder whose owner differs from the one
    in its key;
  - a link in the file's place, and a folder that is a link or open to
    others, are left alone;
  - the name and the environment's paths are held to their rules;
  - the database that is pruned is a copy, the one the Tor client writes
    is left unchanged, a database with a trigger or a view of its own is
    not kept, and a query that would not end is stopped at its time limit
    (`src/state/prune.rs`).
- Offline (`src/state/mod.rs`): a state that opened but could not be
  read is neither discarded nor sealed over; a purge leaves no file moved
  aside, and removes a file it cannot overwrite and reports it.
- Offline (`src/state/identity.rs`, `src/state/keys.rs`,
  `src/working_dir.rs`): the machine is identified by the sources that
  answer, the first identifier that answers is used, and none is a
  failure; a given identity replaces the detected one, and keeps
  applications apart; a program is run without the environment and
  within its limits; keys that cannot be opened or read are an error and
  are left alone; the files of a working folder on disk are overwritten before
  they are removed, and nothing is removed from a folder the crate did
  not create.
- Against the live Tor network (`tests/proof.rs`): a session that keeps its
  state has sealed it once its last handle is dropped, and seals it while
  it runs, without any call for either.
- On a private Tor network (`tests/lab.rs`): a second run starts from
  the state the first kept, with nothing discarded; a state made
  unreadable is discarded once, when a start from nothing works; and a
  folder in its place is left alone, with `Event::StateNotKept`.
- Every check above is rerun whenever the Tor client's release changes.

## What the tests do not cover

- No test checks that a warm start is faster than a cold one.
- No test compares the remaining microdescriptors with a real consensus's
  list; the offline tests use purpose-made rows.
- No test checks that a warm start downloads nothing beyond what a refresh
  would fetch, or that a second run keeps the first run's guards.

## Limits of the pruning

- Every certificate that has not expired is kept, since keeping only
  those named by the kept consensus's signatures would require parsing
  the consensus.
- A pending consensus newer than the kept one might save start-up time,
  but it is dropped because it adds another timestamp.
