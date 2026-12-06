# Per-contact queue onions

The introduction onion in a contact link is the same address for everyone who
received that link. Two contacts can compare it and see they are talking to
the same person. After a contact is verified, the desktop client generates a
fresh Tor v3 onion for that contact alone and sends the address inside the
existing ratchet. Later messages go to that onion.

This is the desktop TUI only. Android does not publish hidden services, and
it does not read or write this book.

## What a contact learns

Before the offer, and for any contact who never accepts one, sends still use
the introduction onion. That is how a new session starts. It is not a
fallback from a queue that was already stored.

After both sides have accepted an offer, each sends to the other's queue
onion. Those two addresses are independent. A third contact does not see
them in later frames.

The contact link and the one-time invite still carry the introduction onion
and the long-term Ed25519 and X25519 keys. Anyone who already has that same
link can still match those keys. A queue onion is not a second identity.
The SAS stays on the long-term keys.

There is no cover traffic. A queue hides the shared address. It does not
hide that a frame was sent, or when.

## How an offer moves

`:listen` publishes the introduction onion, then one hidden service per
verified contact who is not blocked, up to 16. Each service uses its own
`ED25519-V3` expanded secret. If Tor's ServiceID is not the onion that
secret produces, that service is dropped and the address is not offered.

The offer plaintext is 124 bytes: `HCQ1`, the 56-character hostname, and an
Ed25519 signature over `HashChat-contact-queue-v1`, the sender's long-term
Ed25519 key, the recipient's long-term Ed25519 key, and the onion public
key. It is padded and sealed like any other message. The hint is empty when
sealed send is on.

A signature that checks is not shown as chat. The same offer again changes
nothing. A signature that checks but names the introduction onion, another
contact's onion, or a queue already given to someone else is refused and
not shown. A payload that is not a valid offer is shown as a normal message.

A peer built before this change will show one unreadable line (the offer is
not text) and will keep sending to the introduction onion. `:queues send`
asks again. Each ask uses one ratchet message.

Offers wait out send jitter, the bridge hold, and a down Tor the same way a
chat message does. Nothing is sealed while Tor SOCKS is down. The offer is
marked sent when the frame is in the encrypted queue, not when SOCKS accepts
it.

## What is stored

The book lives in the encrypted profile (blob v16). Each entry holds the
inbox secret, the inbox hostname, the peer's hostname, and whether an offer
has been queued. At most 16 entries. Contacts past the cap stay on the
introduction onion.

Extreme posture writes an empty book. The keys stay in memory until the
session ends. A backup omits the book, the same way it omits relay tokens,
so a restored profile generates new queues. `:wipe` zeroizes the book.
Deleting a contact drops that entry, the published service, and pending
frames addressed to either onion. Changing a contact's signed identity
forgets the peer's queue, because the offer was bound to the old key.

A queue record that does not parse refuses every send to that profile. The
client does not guess and fall back to the introduction onion: a broken
record might be hiding a queue that was already agreed. `:queues` then
prints `queues refused` and nothing else from the record.

A missing peer queue (no offer accepted yet) still uses the introduction
onion. A stored hostname that is not a valid v3 onion refuses the send.

## What the screen shows

`:queues` prints counts: inboxes, peers, offers queued, services published,
and the cap. `:evidence` prints the same counts. Neither prints an onion
address or a key. `:queues send` clears the "offer queued" flags and queues
the offers again. It needs `:listen` first.

`:listen` while already listening publishes any new inboxes and queues any
offers that have not been sent. `:verify` does the same when a service is
already up.

Frames that arrive on a contact's queue are opened only with that contact's
ratchet. They are not tried as an invite hello and not tried against anyone
else. A blocked contact's queue is dropped without decrypt, and the service
is withdrawn when you block them.
