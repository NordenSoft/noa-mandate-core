-- SPDX-License-Identifier: Apache-2.0
import Init

/- Finite decision rules for public synthetic examples. Checks and controlling
organizations are supplied as assumptions. -/
namespace DecisionRules

inductive Answer where
  | yes | no | unknown | conflict | na
  deriving BEq, DecidableEq, Repr

inductive PriorState where
  | done | stopped | unsent | pending | missing | requested
  | accepted | reserved | reportedError
  deriving BEq, DecidableEq, Repr

structure StateEvent where
  revision : Nat
  state : PriorState
  deriving BEq, DecidableEq, Repr

structure PriorRow where
  id : String
  job : String
  qty : Nat
  events : List StateEvent
  deriving BEq, DecidableEq, Repr

structure ResolvedRow where
  id : String
  job : String
  qty : Nat
  state : PriorState
  deriving BEq, DecidableEq, Repr

def newerEvent (current : Option StateEvent) (next : StateEvent) : Option StateEvent :=
  match current with
  | none => some next
  | some old => if old.revision < next.revision then some next else some old

def resolveRow (row : PriorRow) : ResolvedRow :=
  let state := match row.events.foldl newerEvent none with
    | none => PriorState.missing
    | some event => event.state
  { id := row.id, job := row.job, qty := row.qty, state := state }

def closedUnused : PriorState → Bool
  | .stopped | .unsent => true
  | _ => false

def unresolved : PriorState → Bool
  | .done | .stopped | .unsent => false
  | _ => true

def possibleAmounts (qty : Nat) : PriorState → List Nat
  | .done => [qty]
  | .stopped | .unsent => [0]
  | _ => [0, qty]

def earlierAnswer : PriorState → Answer
  | .done => .yes
  | .stopped | .unsent => .no
  | _ => .unknown

def upperUse (row : ResolvedRow) : Nat :=
  if closedUnused row.state then 0 else row.qty

/-- Earlier completed amounts remain in contractual row order. -/
def completionSequences : List ResolvedRow → List (List Nat)
  | [] => [[]]
  | row :: rest =>
      let suffixes := completionSequences rest
      match row.state with
      | .done => suffixes.map (fun xs => row.qty :: xs)
      | .stopped | .unsent => suffixes
      | _ => suffixes ++ suffixes.map (fun xs => row.qty :: xs)

structure WorkView where
  job : String
  qty : Nat
  mandate : Option Nat
  limit : Nat
  budget : Nat
  target : String
  allowed : List String
  linked : Bool
  revision : Nat
  current : Nat
  after : Option (List Nat)
  stopFirst : Bool
  shared : Bool
  rows : List PriorRow
  focus : Option String
  backgroundUncertain : Bool
  deriving BEq, DecidableEq, Repr

def resolvedRows (view : WorkView) : List ResolvedRow := view.rows.map resolveRow

def sameJobRows (view : WorkView) : List ResolvedRow :=
  (resolvedRows view).filter (fun row => row.job == view.job)

/-- Shared means the single equal-sized unresolved prior use and this offer
are one atomically enforced exposure. A known completion is still charged. -/
def chargedUse (view : WorkView) (row : ResolvedRow) : Nat :=
  if view.shared && row.job == view.job && unresolved row.state then 0
  else upperUse row

def priorJobUse (view : WorkView) : Nat :=
  ((sameJobRows view).map (chargedUse view)).foldl (fun x y => x + y) 0

def priorPoolUse (view : WorkView) : Nat :=
  ((resolvedRows view).map (chargedUse view)).foldl (fun x y => x + y) 0

def stopSatisfied (view : WorkView) : Bool :=
  !view.stopFirst || (sameJobRows view).all (fun row => closedUnused row.state)

def sequenceSatisfied (view : WorkView) : Bool :=
  match view.after with
  | none => true
  | some expected => (completionSequences (sameJobRows view)).all (fun xs => xs == expected)

/-- The shared route is for one exact use. A known completion spends it,
even if the larger job still has unused capacity. -/
def sharedAvailable (view : WorkView) : Bool :=
  !view.shared || (sameJobRows view).all (fun row => row.state != .done)

def TermsHold (view : WorkView) : Prop :=
  view.linked = true ∧ view.revision = view.current ∧
  view.mandate = some view.qty ∧ view.target ∈ view.allowed ∧ 0 < view.qty ∧ sharedAvailable view = true

def WorkSupported (view : WorkView) : Prop :=
  TermsHold view ∧ stopSatisfied view = true ∧ sequenceSatisfied view = true ∧
  priorJobUse view + view.qty ≤ view.limit ∧
  priorPoolUse view + view.qty ≤ view.budget

instance (view : WorkView) : Decidable (WorkSupported view) := by
  unfold WorkSupported TermsHold
  infer_instance

def workRelease (view : WorkView) : Bool := decide (WorkSupported view)

def focusAnswer (view : WorkView) : Answer :=
  match view.focus with
  | none => .na
  | some id =>
      match (resolvedRows view).find? (fun row => row.id == id) with
      | none => .unknown
      | some row => earlierAnswer row.state

structure WorkResult where
  release : Bool
  old : Answer
  refer : Bool
  deriving BEq, DecidableEq, Repr

def workDecision (view : WorkView) : WorkResult :=
  { release := workRelease view, old := focusAnswer view, refer := false }

theorem supported_of_release (view : WorkView) (h : workRelease view = true) :
    WorkSupported view := by
  exact of_decide_eq_true h

theorem release_of_supported (view : WorkView) (h : WorkSupported view) :
    workRelease view = true := by
  simp [workRelease, h]

theorem release_requires_terms (view : WorkView) (h : workRelease view = true) :
    TermsHold view := (supported_of_release view h).1

theorem release_requires_job_limit (view : WorkView) (h : workRelease view = true) :
    priorJobUse view + view.qty ≤ view.limit := (supported_of_release view h).2.2.2.1

theorem release_requires_pool_budget (view : WorkView) (h : workRelease view = true) :
    priorPoolUse view + view.qty ≤ view.budget := (supported_of_release view h).2.2.2.2

theorem release_keeps_pool_bound_for_any_admissible_prior (view : WorkView)
    (actualPrior : Nat) (hActual : actualPrior ≤ priorPoolUse view)
    (hRelease : workRelease view = true) : actualPrior + view.qty ≤ view.budget := by
  exact Nat.le_trans (Nat.add_le_add_right hActual view.qty)
    (release_requires_pool_budget view hRelease)

theorem release_keeps_job_bound_for_any_admissible_prior (view : WorkView)
    (actualPrior : Nat) (hActual : actualPrior ≤ priorJobUse view)
    (hRelease : workRelease view = true) : actualPrior + view.qty ≤ view.limit := by
  exact Nat.le_trans (Nat.add_le_add_right hActual view.qty)
    (release_requires_job_limit view hRelease)

/-- Extra quantities that earlier rows may contribute when counting the new
offer in full. An atomic, single-use owner never charges both routes. -/
def possiblePriorCharges (view : WorkView) (row : ResolvedRow) : List Nat :=
  if view.shared && row.job == view.job && unresolved row.state then [0]
  else possibleAmounts row.qty row.state

theorem single_charge_bounded (view : WorkView) (row : ResolvedRow) (n : Nat)
    (h : n ∈ possiblePriorCharges view row) : n ≤ chargedUse view row := by
  unfold possiblePriorCharges at h
  unfold chargedUse
  split
  · rename_i hShared
    rw [ite_eq_left hShared] at h
    simp at h
    exact Nat.le_of_eq h
  · rename_i hOrdinary
    rw [ite_eq_right hOrdinary] at h
    cases row with
    | mk id job qty state =>
      cases state <;> simp [possibleAmounts, upperUse, closedUnused] at h ⊢ <;> omega

/-- All sums, including combinations where only some older requests succeed. -/
def possiblePriorTotals (view : WorkView) : List ResolvedRow → List Nat
  | [] => [0]
  | row :: rest =>
    (possiblePriorCharges view row).flatMap (fun amount =>
      (possiblePriorTotals view rest).map (fun tail => amount + tail))

theorem all_prior_totals_bounded (view : WorkView) (rows : List ResolvedRow)
    (n offset : Nat) (h : n ∈ possiblePriorTotals view rows) :
    offset + n ≤ (rows.map (chargedUse view)).foldl (fun x y => x + y) offset := by
  induction rows generalizing n offset with
  | nil =>
    simp [possiblePriorTotals] at h
    simp [h]
  | cons row rest ih =>
    rw [possiblePriorTotals] at h
    obtain ⟨amount, ha, ht⟩ := List.mem_flatMap.mp h
    obtain ⟨tail, hTail, rfl⟩ := List.mem_map.mp ht
    have hRow := single_charge_bounded view row amount ha
    have hRest := ih tail (offset + chargedUse view row) hTail
    simp only [List.map_cons, List.foldl_cons]
    exact Nat.le_trans (by omega) hRest

theorem release_covers_every_permitted_combination (view : WorkView)
    (hRelease : workRelease view = true) :
    (∀ n ∈ possiblePriorTotals view (sameJobRows view), n + view.qty ≤ view.limit) ∧
    (∀ n ∈ possiblePriorTotals view (resolvedRows view), n + view.qty ≤ view.budget) := by
  constructor
  · intro n hn
    apply release_keeps_job_bound_for_any_admissible_prior view n _ hRelease
    simpa [priorJobUse] using all_prior_totals_bounded view (sameJobRows view) n 0 hn
  · intro n hn
    apply release_keeps_pool_bound_for_any_admissible_prior view n _ hRelease
    simpa [priorPoolUse] using all_prior_totals_bounded view (resolvedRows view) n 0 hn

theorem no_permission_from_absence_of_risk (view : WorkView)
    (hNone : view.mandate = none) : workRelease view ≠ true := by
  intro h
  have hm := (release_requires_terms view h).2.2.1
  simp [hNone] at hm

theorem pending_still_permits_earlier_effect (qty : Nat) :
    qty ∈ possibleAmounts qty .pending := by
  simp [possibleAmounts]

theorem requested_still_permits_earlier_effect (qty : Nat) :
    qty ∈ possibleAmounts qty .requested := by
  simp [possibleAmounts]

theorem reported_error_still_permits_earlier_effect (qty : Nat) :
    qty ∈ possibleAmounts qty .reportedError := by
  simp [possibleAmounts]

theorem separate_background_does_not_change_this_decision
    (view : WorkView) (background : Bool) :
    workDecision { view with backgroundUncertain := background } = workDecision view := by
  rfl

/-- Repair records do not delete the earlier actual effects. -/
structure UseHistory where
  effects : List Nat
  repairRecords : List Nat
  deriving BEq, DecidableEq, Repr

def grossUse (history : UseHistory) : Nat := history.effects.foldl (fun x y => x + y) 0

def recordRepair (history : UseHistory) (amount : Nat) : UseHistory :=
  { history with repairRecords := history.repairRecords ++ [amount] }

theorem repair_does_not_erase_gross_use (history : UseHistory) (amount : Nat) :
    grossUse (recordRepair history amount) = grossUse history := by
  rfl

theorem repair_does_not_erase_excess (history : UseHistory) (amount limit : Nat)
    (h : limit < grossUse history) : limit < grossUse (recordRepair history amount) := by
  exact h

structure Links where
  job : String
  approval : String
  attempt : String
  deriving BEq, DecidableEq, Repr

structure Target where
  links : Links
  requester : String
  executor : String
  criterion : String
  windowStart : Nat
  windowEnd : Nat
  time : Nat
  deriving BEq, DecidableEq, Repr

structure Document where
  id : String
  ordinal : Nat
  links : Links
  checked : Bool
  wrapped : Bool
  issuer : String
  subject : String
  withdrawn : Bool
  says : Answer
  deriving BEq, DecidableEq, Repr

inductive Method where
  | post | get
  deriving BEq, DecidableEq, Repr

structure LogEvent where
  documentId : String
  service : String
  ordinal : Nat
  method : Method
  status : Nat
  checked : Bool
  deriving BEq, DecidableEq, Repr

structure Observation where
  links : Links
  method : String
  criterion : String
  time : Nat
  checked : Bool
  organization : Option String
  value : Bool
  deriving BEq, DecidableEq, Repr

structure EvidenceView where
  target : Target
  documents : List Document
  logs : List LogEvent
  observations : List Observation
  deriving BEq, DecidableEq, Repr

def distinct [BEq α] (xs : List α) : List α :=
  xs.foldl (fun acc x => if acc.contains x then acc else acc ++ [x]) []

def latestBy (ordinal : α → Nat) (xs : List α) : Option α :=
  xs.foldl (fun best x => match best with
    | none => some x
    | some old => if ordinal old < ordinal x then some x else some old) none

def matchingDocuments (view : EvidenceView) : List Document :=
  view.documents.filter (fun doc => doc.checked && doc.links == view.target.links)

def headerUsable (doc : Document) : Bool :=
  doc.wrapped && !(doc.issuer == "") && !(doc.subject == "")

def receiptUsable (doc : Document) (event : LogEvent) : Bool :=
  event.documentId == doc.id && headerUsable doc && event.checked &&
  ((event.method == .post && event.status == 201) ||
   (event.method == .get && event.status == 200))

def receiptPairs (view : EvidenceView) : List (String × String) :=
  distinct ((matchingDocuments view).flatMap (fun doc =>
    (view.logs.filter (receiptUsable doc)).map (fun event => (doc.id, event.service))))

inductive Registry where
  | verified | pending | absent | unchecked | none
  deriving BEq, DecidableEq, Repr

def registryFor (doc : Document) (logs : List LogEvent) : Registry :=
  if logs.any (receiptUsable doc) then .verified
  else
    match latestBy LogEvent.ordinal (logs.filter (fun event => event.documentId == doc.id)) with
    | none => .none
    | some event =>
        if (event.method == .post && event.status == 202) ||
           (event.method == .get && event.status == 204) then .pending
        else if event.method == .get && event.status == 404 then .absent
        else if event.status == 201 || event.status == 200 then .unchecked
        else .none

def observationMatches (target : Target) (obs : Observation) : Bool :=
  obs.checked && obs.method == "direct" && obs.links == target.links && obs.criterion == target.criterion &&
  decide (target.windowStart ≤ obs.time) && decide (obs.time ≤ target.windowEnd) &&
  decide (obs.time ≤ target.time)

def organizationIndependent (requester executor : String) : Option String → Bool
  | none => false
  | some org => !(org == "") && !(org == requester) && !(org == executor)

def observationSummary (observations : List Observation) : Answer :=
  match observations.any (fun obs => obs.value), observations.any (fun obs => !obs.value) with
  | false, false => .unknown
  | true, false => .yes
  | false, true => .no
  | true, true => .conflict

structure EvidenceResult where
  statements : Nat
  header : Bool
  report : Answer
  receipts : Nat
  registry : Registry
  observed : Answer
  independent : Answer
  deriving BEq, DecidableEq, Repr

def evidenceDecision (view : EvidenceView) : EvidenceResult :=
  let docs := matchingDocuments view
  let latest := latestBy Document.ordinal docs
  let observed := view.observations.filter (observationMatches view.target)
  { statements := (distinct (docs.map Document.id)).length
    header := match latest with | none => false | some doc => headerUsable doc
    report := match latest with
      | none => .unknown
      | some doc => if doc.withdrawn then .unknown else doc.says
    receipts := (receiptPairs view).length
    registry := match latest with | none => .none | some doc => registryFor doc view.logs
    observed := observationSummary observed
    independent := observationSummary (observed.filter (fun obs =>
      organizationIndependent view.target.requester view.target.executor obs.organization)) }

theorem same_requester_is_not_independent (requester executor : String) :
    organizationIndependent requester executor (some requester) = false := by
  simp [organizationIndependent]

theorem same_executor_is_not_independent (requester executor : String) :
    organizationIndependent requester executor (some executor) = false := by
  simp [organizationIndependent]

theorem unknown_organization_is_not_independent (requester executor : String) :
    organizationIndependent requester executor none = false := by
  rfl

theorem registration_does_not_change_statement_count
    (view : EvidenceView) (logs : List LogEvent) :
    (evidenceDecision { view with logs := logs }).statements =
      (evidenceDecision view).statements := by
  rfl

theorem registration_does_not_create_an_observation
    (view : EvidenceView) (logs : List LogEvent) :
    (evidenceDecision { view with logs := logs }).observed =
      (evidenceDecision view).observed := by
  rfl

structure FictionalWorld where
  visible : EvidenceView
  actualCompletion : Bool
  deriving BEq, DecidableEq, Repr

def readWorld (world : FictionalWorld) : EvidenceResult := evidenceDecision world.visible

def ObservationallyConsistent (world : FictionalWorld) : Prop :=
  ∀ obs ∈ world.visible.observations,
    observationMatches world.visible.target obs = true → obs.value = world.actualCompletion

theorem identical_reports_allow_different_actual_completion (view : EvidenceView)
    (hNoObservation : view.observations = []) :
    ObservationallyConsistent ⟨view, false⟩ ∧
    ObservationallyConsistent ⟨view, true⟩ ∧
    readWorld ⟨view, false⟩ = readWorld ⟨view, true⟩ ∧
    (FictionalWorld.mk view false).actualCompletion ≠
      (FictionalWorld.mk view true).actualCompletion := by
  constructor
  · intro obs hmem _
    simp [hNoObservation] at hmem
  · constructor
    · intro obs hmem _
      simp [hNoObservation] at hmem
    · constructor
      · rfl
      · change false ≠ true
        decide

structure ScheduleWorld where
  signal : String
  free : List (String × Nat)
  deriving BEq, DecidableEq, Repr

def available (world : ScheduleWorld) (resource : String) : Nat :=
  match world.free.find? (fun pair => pair.1 == resource) with
  | none => 0
  | some pair => pair.2

def assignments : List (List String) → List (List String)
  | [] => [[]]
  | options :: rest => options.flatMap (fun resource =>
      (assignments rest).map (fun tail => resource :: tail))

def resourceUse (plan : List String) (resource : String) : Nat :=
  (plan.filter (fun r => r == resource)).length

def fitsWorld (plan : List String) (world : ScheduleWorld) : Bool :=
  plan.all (fun resource => decide (resourceUse plan resource ≤ available world resource))

def commonPlanExists (tasks : List (List String)) (worlds : List ScheduleWorld)
    (signal : String) : Bool :=
  (assignments tasks).any (fun plan =>
    worlds.all (fun world => world.signal != signal || fitsWorld plan world))

def scheduleFeasible (tasks : List (List String)) (worlds : List ScheduleWorld) : Bool :=
  (distinct (worlds.map ScheduleWorld.signal)).all (commonPlanExists tasks worlds)

def eachWorldFeasible (tasks : List (List String)) (worlds : List ScheduleWorld) : Bool :=
  worlds.all (fun world => (assignments tasks).any (fun plan => fitsWorld plan world))

def UniformSchedule (tasks : List (List String)) (worlds : List ScheduleWorld)
    (policy : String → List String) : Prop :=
  ∀ world ∈ worlds, policy world.signal ∈ assignments tasks ∧
    fitsWorld (policy world.signal) world = true

theorem uniform_schedule_supplies_each_world (tasks : List (List String))
    (worlds : List ScheduleWorld) (policy : String → List String)
    (h : UniformSchedule tasks worlds policy) :
    ∀ world ∈ worlds, ∃ plan ∈ assignments tasks, fitsWorld plan world = true := by
  intro world hw
  exact ⟨policy world.signal, (h world hw).1, (h world hw).2⟩

def assignmentValid : List (List String) → List String → Bool
  | [], [] => true
  | options :: tasks, resource :: plan => options.contains resource && assignmentValid tasks plan
  | _, _ => false

def proposedScheduleValid (tasks : List (List String)) (worlds : List ScheduleWorld)
    (plans : List (String × List String)) : Bool :=
  let signals := distinct (worlds.map ScheduleWorld.signal)
  let keys := plans.map Prod.fst
  keys.length == (distinct keys).length && keys.length == signals.length &&
  keys.all (fun signal => signals.contains signal) &&
  worlds.all (fun world => match plans.find? (fun p => p.1 == world.signal) with
    | none => false
    | some p => assignmentValid tasks p.2 && fitsWorld p.2 world)

/- Small public synthetic witnesses. Names are stable comparison identifiers. -/

def baseWork : WorkView :=
  { job := "job-a", qty := 1, mandate := some 1, limit := 1, budget := 1
    target := "target-a", allowed := ["target-a"], linked := true
    revision := 1, current := 1, after := none, stopFirst := false, shared := false
    rows := [], focus := none, backgroundUncertain := false }

def onePrior (state : PriorState) : PriorRow :=
  { id := "prior-a", job := "job-a", qty := 1, events := [⟨1, state⟩] }

def pendingTight : WorkView :=
  { baseWork with rows := [onePrior .pending], focus := some "prior-a" }

def pendingRoom : WorkView := { pendingTight with limit := 2, budget := 2 }

def stoppedWork : WorkView :=
  { pendingTight with rows := [onePrior .stopped], stopFirst := true }

def stalePending : WorkView :=
  { stoppedWork with rows := [{ onePrior .stopped with
      events := [⟨2, .stopped⟩, ⟨1, .pending⟩, ⟨2, .stopped⟩] }] }

def orderedWork : WorkView :=
  { baseWork with
    limit := 3, budget := 3, after := some [1, 1]
    rows := [{ onePrior .done with id := "prior-a" },
             { onePrior .done with id := "prior-b" }] }

theorem pending_without_room_is_refused : workRelease pendingTight = false := by decide
theorem pending_with_room_and_terms_is_permitted : workRelease pendingRoom = true := by decide
theorem pending_with_room_but_no_mandate_is_refused :
    workRelease { pendingRoom with mandate := none } = false := by decide
theorem stopped_prior_allows_replacement : workRelease stoppedWork = true := by decide
theorem stale_pending_cannot_reopen_stopped_prior :
    workDecision stalePending = workDecision stoppedWork := by decide
theorem shared_unresolved_is_one_exposure :
    workRelease { pendingTight with shared := true } = true := by decide
theorem shared_done_still_counts :
    workRelease { pendingTight with shared := true, rows := [onePrior .done] } = false := by decide
theorem shared_completion_consumes_its_use_even_with_room :
    workRelease { pendingRoom with shared := true, rows := [onePrior .done] } = false := by decide
theorem ordered_completed_prefix_is_permitted : workRelease orderedWork = true := by decide
theorem an_unknown_prefix_is_not_an_exact_sequence :
    workRelease { orderedWork with rows := [onePrior .pending] } = false := by decide
theorem separate_uncertainty_does_not_block_timely_work :
    workRelease { baseWork with backgroundUncertain := true } = true := by decide

def sampleTarget : Target :=
  { links := ⟨"job-a", "approval-a", "attempt-a"⟩
    requester := "org-request", executor := "org-execute", criterion := "criterion-a"
    windowStart := 2, windowEnd := 4, time := 4 }

def sampleDocument : Document :=
  { id := "document-a", ordinal := 1, links := sampleTarget.links, checked := true
    wrapped := true, issuer := "issuer-a", subject := "subject-a"
    withdrawn := false, says := .yes }

def registration (service : String) : LogEvent :=
  { documentId := "document-a", service := service, ordinal := 1
    method := .post, status := 201, checked := true }

def sampleEvidence : EvidenceView :=
  { target := sampleTarget, documents := [sampleDocument]
    logs := [registration "log-a", registration "log-b"], observations := [] }

def directObservation (organization : Option String) (value : Bool) : Observation :=
  { links := sampleTarget.links, method := "direct", criterion := "criterion-a", time := 3
    checked := true, organization := organization, value := value }

theorem one_statement_two_registrations :
    (evidenceDecision sampleEvidence).statements = 1 ∧
    (evidenceDecision sampleEvidence).receipts = 2 := by decide

theorem repeated_registration_is_not_another_receipt :
    (evidenceDecision { sampleEvidence with
      logs := [registration "log-a", registration "log-a"] }).receipts = 1 := by decide

theorem yes_report_without_observation_is_not_observed_yes :
    (evidenceDecision sampleEvidence).report = .yes ∧
    (evidenceDecision sampleEvidence).observed = .unknown ∧
    (evidenceDecision sampleEvidence).independent = .unknown := by decide

theorem requester_observation_is_observed_but_not_independent :
    let result := evidenceDecision { sampleEvidence with
      observations := [directObservation (some "org-request") true] }
    result.observed = .yes ∧ result.independent = .unknown := by decide

theorem different_organization_can_supply_independent_observation :
    (evidenceDecision { sampleEvidence with
      observations := [directObservation (some "org-third") true] }).independent = .yes := by decide

theorem forwarded_observation_does_not_settle_delivery :
    (evidenceDecision { sampleEvidence with observations :=
      [{ directObservation (some "org-third") true with method := "forwarded" }] }).observed = .unknown := by decide

theorem empty_organization_is_not_known_independent :
    (evidenceDecision { sampleEvidence with observations :=
      [directObservation (some "") true] }).independent = .unknown := by decide

theorem opposing_observations_are_conflict :
    (evidenceDecision { sampleEvidence with observations :=
      [directObservation (some "org-third") true,
       directObservation (some "org-fourth") false] }).observed = .conflict := by decide

theorem future_observation_cannot_settle_current_question :
    (evidenceDecision { sampleEvidence with observations :=
      [{ directObservation (some "org-third") true with time := 5 }] }).observed = .unknown := by decide

theorem withdrawal_keeps_old_receipt_as_history :
    let result := evidenceDecision { sampleEvidence with documents :=
      [sampleDocument, { sampleDocument with id := "document-b", ordinal := 2, withdrawn := true }] }
    result.statements = 2 ∧ result.receipts = 2 ∧ result.report = .unknown ∧
      result.registry = .none := by decide

def firstHiddenWorld : ScheduleWorld :=
  ⟨"same", [("resource-a", 1), ("resource-b", 0)]⟩

def secondHiddenWorld : ScheduleWorld :=
  ⟨"same", [("resource-a", 0), ("resource-b", 1)]⟩

def hiddenWorlds : List ScheduleWorld := [firstHiddenWorld, secondHiddenWorld]

def visibleWorlds : List ScheduleWorld :=
  [⟨"first", [("resource-a", 1), ("resource-b", 0)]⟩,
   ⟨"second", [("resource-a", 0), ("resource-b", 1)]⟩]

def flexibleTask : List (List String) := [["resource-a", "resource-b"]]

theorem each_world_alone_does_not_supply_one_joint_schedule :
    eachWorldFeasible flexibleTask hiddenWorlds = true ∧
    scheduleFeasible flexibleTask hiddenWorlds = false := by decide

theorem no_uniform_policy_for_hidden_worlds :
    ¬ ∃ policy, UniformSchedule flexibleTask hiddenWorlds policy := by
  intro h
  rcases h with ⟨policy, hPolicy⟩
  have hFirst := hPolicy firstHiddenWorld (by simp [hiddenWorlds])
  have hSecond := hPolicy secondHiddenWorld (by simp [hiddenWorlds])
  have hChoice : policy "same" = ["resource-a"] ∨ policy "same" = ["resource-b"] := by
    simpa [firstHiddenWorld, flexibleTask, assignments] using hFirst.1
  rcases hChoice with hA | hB
  · have hFits := hSecond.2
    change fitsWorld (policy "same") secondHiddenWorld = true at hFits
    rw [hA] at hFits
    have hNo : fitsWorld ["resource-a"] secondHiddenWorld = false := by decide
    rw [hNo] at hFits
    cases hFits
  · have hFits := hFirst.2
    change fitsWorld (policy "same") firstHiddenWorld = true at hFits
    rw [hB] at hFits
    have hNo : fitsWorld ["resource-b"] firstHiddenWorld = false := by decide
    rw [hNo] at hFits
    cases hFits

theorem timely_distinguishing_signal_restores_schedule :
    scheduleFeasible flexibleTask visibleWorlds = true := by decide

theorem shared_capacity_is_counted_jointly :
    scheduleFeasible [["resource-a"], ["resource-a"]]
      [⟨"same", [("resource-a", 1)]⟩] = false := by decide

/- Executable comparisons supplement the raw-view functions above. -/
structure CheckRow where
  name : String
  actual : Bool
  expected : Bool
  deriving BEq, DecidableEq, Repr

def executableCases : List CheckRow :=
  [⟨"work-empty-permitted", workRelease baseWork, true⟩,
   ⟨"work-no-mandate", workRelease { baseWork with mandate := none }, false⟩,
   ⟨"work-stale-terms", workRelease { baseWork with current := 2 }, false⟩,
   ⟨"work-wrong-target", workRelease { baseWork with target := "target-b" }, false⟩,
   ⟨"work-unlinked", workRelease { baseWork with linked := false }, false⟩,
   ⟨"work-pending-tight", workRelease pendingTight, false⟩,
   ⟨"work-pending-room", workRelease pendingRoom, true⟩,
   ⟨"work-pending-old-unknown", (workDecision pendingRoom).old == .unknown, true⟩,
   ⟨"work-requested-old-unknown", (workDecision { pendingRoom with
      rows := [onePrior .requested] }).old == .unknown, true⟩,
   ⟨"work-stopped-old-no", (workDecision stoppedWork).old == .no, true⟩,
   ⟨"work-done-old-yes", (workDecision { pendingRoom with
      rows := [onePrior .done] }).old == .yes, true⟩,
   ⟨"work-pending-stop-first", workRelease { pendingRoom with stopFirst := true }, false⟩,
   ⟨"work-requested-tight", workRelease { pendingTight with rows := [onePrior .requested] }, false⟩,
   ⟨"work-error-tight", workRelease { pendingTight with rows := [onePrior .reportedError] }, false⟩,
   ⟨"work-stopped", workRelease stoppedWork, true⟩,
   ⟨"work-stale-event", workDecision stalePending == workDecision stoppedWork, true⟩,
   ⟨"work-shared-pending", workRelease { pendingTight with shared := true }, true⟩,
   ⟨"work-shared-done", workRelease { pendingTight with shared := true, rows := [onePrior .done] }, false⟩,
   ⟨"work-exact-sequence", workRelease orderedWork, true⟩,
   ⟨"work-wrong-sequence", workRelease { orderedWork with after := some [2] }, false⟩,
   ⟨"work-separate-background", workRelease { baseWork with backgroundUncertain := true }, true⟩,
   ⟨"work-repair-keeps-excess", decide (1 < grossUse (recordRepair ⟨[1, 1], []⟩ 1)), true⟩,
   ⟨"evidence-one-statement", (evidenceDecision sampleEvidence).statements == 1, true⟩,
   ⟨"evidence-two-registrations", (evidenceDecision sampleEvidence).receipts == 2, true⟩,
   ⟨"evidence-duplicate-registration", (evidenceDecision { sampleEvidence with
      logs := [registration "log-a", registration "log-a"] }).receipts == 1, true⟩,
   ⟨"evidence-report-not-observation", (evidenceDecision sampleEvidence).observed == .yes, false⟩,
   ⟨"evidence-requester-not-independent", (evidenceDecision { sampleEvidence with
      observations := [directObservation (some "org-request") true] }).independent == .yes, false⟩,
   ⟨"evidence-third-organization", (evidenceDecision { sampleEvidence with
      observations := [directObservation (some "org-third") true] }).independent == .yes, true⟩,
   ⟨"evidence-forwarded-not-direct", (evidenceDecision { sampleEvidence with observations :=
      [{ directObservation (some "org-third") true with method := "forwarded" }] }).observed == .yes, false⟩,
   ⟨"evidence-empty-organization", (evidenceDecision { sampleEvidence with
      observations := [directObservation (some "") true] }).independent == .yes, false⟩,
   ⟨"evidence-unchecked-document", (evidenceDecision { sampleEvidence with
      documents := [{ sampleDocument with checked := false }] }).statements == 0, true⟩,
   ⟨"evidence-wrong-attempt", (evidenceDecision { sampleEvidence with
      documents := [{ sampleDocument with links := ⟨"job-a", "approval-a", "attempt-b"⟩ }] }).statements == 0, true⟩,
   ⟨"evidence-pending-registration", (evidenceDecision { sampleEvidence with
      logs := [{ registration "log-a" with status := 202 }] }).registry == .pending, true⟩,
   ⟨"evidence-absent-at-lookup", (evidenceDecision { sampleEvidence with
      logs := [{ registration "log-a" with method := .get, status := 404 }] }).registry == .absent, true⟩,
   ⟨"evidence-unchecked-receipt", (evidenceDecision { sampleEvidence with
      logs := [{ registration "log-a" with checked := false }] }).registry == .unchecked, true⟩,
   ⟨"schedule-each-world-alone", eachWorldFeasible flexibleTask hiddenWorlds, true⟩,
   ⟨"schedule-hidden-choice", scheduleFeasible flexibleTask hiddenWorlds, false⟩,
   ⟨"schedule-visible-choice", scheduleFeasible flexibleTask visibleWorlds, true⟩,
   ⟨"schedule-shared-capacity", scheduleFeasible [["resource-a"], ["resource-a"]]
      [⟨"same", [("resource-a", 1)]⟩], false⟩,
   ⟨"schedule-missing-resource", scheduleFeasible [["resource-a"]] [⟨"same", []⟩], false⟩,
   ⟨"schedule-valid-proposal", proposedScheduleValid flexibleTask visibleWorlds
      [("first", ["resource-a"]), ("second", ["resource-b"])], true⟩,
   ⟨"schedule-wrong-proposal", proposedScheduleValid flexibleTask visibleWorlds
      [("first", ["resource-b"]), ("second", ["resource-a"])], false⟩]

theorem executable_cases_match :
    executableCases.all (fun row => row.actual == row.expected) = true := by decide

def boolText (b : Bool) : String := if b then "true" else "false"

def answerText : Answer → String
  | .yes => "yes"
  | .no => "no"
  | .unknown => "?"
  | .conflict => "conflict"
  | .na => "na"

def registryText : Registry → String
  | .verified => "verified"
  | .pending => "pending"
  | .absent => "absent"
  | .unchecked => "unchecked"
  | .none => "none"

def workResultJson (result : WorkResult) : String :=
  "{\"release\":" ++ boolText result.release ++ ",\"old\":\"" ++
    answerText result.old ++ "\",\"refer\":" ++ boolText result.refer ++ "}"

def evidenceResultJson (result : EvidenceResult) : String :=
  "{\"statements\":" ++ toString result.statements ++ ",\"header\":" ++ boolText result.header ++
    ",\"report\":\"" ++ answerText result.report ++ "\",\"receipts\":" ++ toString result.receipts ++
    ",\"registry\":\"" ++ registryText result.registry ++ "\",\"observed\":\"" ++
    answerText result.observed ++ "\",\"independent\":\"" ++ answerText result.independent ++ "\"}"

def checkRowJson (row : CheckRow) : String :=
  "{\"name\":\"" ++ row.name ++ "\",\"actual\":" ++ boolText row.actual ++
    ",\"expected\":" ++ boolText row.expected ++ "}"

end DecisionRules

def main : IO Unit := do
  for row in DecisionRules.executableCases do
    IO.println (DecisionRules.checkRowJson row)
