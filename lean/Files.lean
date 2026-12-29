/-!
# Crash recovery of the file store (`FileBackend` in `crates/vesdb-store/src/backend.rs`)

A write appends a batch in three steps, each durable before the next one starts: all payloads,
all events, the receipt. A server can die anywhere, so each file can hold any first part of what
the running step adds.

`recover` is what `load` does. `recover_atomic`: after a crash anywhere, the log is the old one
or the old one with the whole batch, never a part of it. `recover_keeps_ack`: an acknowledged
batch is always kept.

Only the counts matter for the decision, so payloads and receipts are modelled as numbers. That
torn frames are cut off, and that all un-receipted events share one time, is not modelled: the
crash test in `tests.rs` covers both on real files.
-/
namespace VesdbFiles

/-- What is on disk: events, the number of payloads, and the size in the last receipt. -/
structure Disk (E : Type) where
  events : List E
  payloads : Nat
  receipted : Nat

/-- Where a write of `batch` after `old` can be when the server dies. -/
inductive Crash {E : Type} (old batch : List E) : Disk E → Prop
  | payloads (k : Nat) (h : k ≤ batch.length) :
      Crash old batch ⟨old, old.length + k, old.length⟩
  | events (k : Nat) (h : k ≤ batch.length) :
      Crash old batch ⟨old ++ batch.take k, old.length + batch.length, old.length⟩
  | receipt :
      Crash old batch ⟨old ++ batch, old.length + batch.length, old.length + batch.length⟩

/-- Payloads beyond the last event: go back to the last receipt. -/
def recover {E : Type} (d : Disk E) : List E :=
  if d.events.length < d.payloads then d.events.take d.receipted else d.events

theorem recover_atomic {E : Type} (old batch : List E) (d : Disk E) (h : Crash old batch d) :
    recover d = old ∨ recover d = old ++ batch := by
  cases h with
  | payloads k _ => left; unfold recover; split <;> simp
  | events k hk =>
    unfold recover
    by_cases whole : k = batch.length
    · right; subst whole; simp
    · left
      have : k < batch.length := by omega
      simp [List.length_take, Nat.min_eq_left hk, this]
  | receipt => right; simp [recover]

/-- The receipt is written last, and the write is acknowledged only after it. -/
theorem recover_keeps_ack {E : Type} (old batch : List E) :
    recover ⟨old ++ batch, old.length + batch.length, old.length + batch.length⟩
      = old ++ batch := by
  simp [recover]

/-- The model is not vacuous, and the check is needed: a crash can leave half a batch. -/
example : ∃ d : Disk Nat, Crash [1] [2, 3] d ∧ d.events = [1, 2] ∧ recover d = [1] :=
  ⟨⟨[1, 2], 3, 1⟩, .events 1 (by decide), rfl, rfl⟩

end VesdbFiles
