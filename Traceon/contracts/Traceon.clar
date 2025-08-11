;; Traceon - FraudFence Smart Contract
;; Advanced fraud detection and prevention system for supply chain products
;; Subsidiary contract to TrustScan for specialized fraud barrier functionality
;; Built on Stacks blockchain using Clarity smart contract language

;; Constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-NOT-AUTHORIZED (err u300))
(define-constant ERR-PRODUCT-NOT-FOUND (err u301))
(define-constant ERR-INVALID-SIGNATURE (err u302))
(define-constant ERR-FRAUD-DETECTED (err u303))
(define-constant ERR-INSUFFICIENT-DATA (err u304))
(define-constant ERR-CONTRACT-PAUSED (err u305))
(define-constant ERR-INVALID-THRESHOLD (err u306))
(define-constant ERR-DUPLICATE-REPORT (err u307))
(define-constant ERR-INVALID-ANALYZER (err u308))
(define-constant ERR-PATTERN-EXISTS (err u309))
(define-constant ERR-BLACKLIST-EXISTS (err u310))

;; Data Variables
(define-data-var contract-active bool true)
(define-data-var next-analysis-id uint u1)
(define-data-var next-pattern-id uint u1)
(define-data-var fraud-threshold uint u70) ;; Fraud score threshold (0-100)
(define-data-var total-analyses uint u0)
(define-data-var fraud-cases-detected uint u0)
(define-data-var trustscan-contract (optional principal) none)

;; Data Maps

;; Authorized fraud analyzers (can be AI systems, auditors, etc.)
(define-map fraud-analyzers
  { analyzer: principal }
  {
    name: (string-ascii 64),
    reputation-score: uint,
    analyses-performed: uint,
    accuracy-rate: uint,
    authorized-at: uint,
    is-active: bool
  }
)

;; Product fraud analysis records
(define-map fraud-analyses
  { analysis-id: uint }
  {
    product-id: uint,
    analyzer: principal,
    fraud-score: uint,
    risk-level: (string-ascii 16),
    analysis-timestamp: uint,
    factors-detected: (list 10 (string-ascii 32)),
    confidence-level: uint,
    verification-hash: (buff 32),
    status: (string-ascii 16)
  }
)

;; Fraud pattern recognition database
(define-map fraud-patterns
  { pattern-id: uint }
  {
    pattern-type: (string-ascii 32),
    description: (string-ascii 256),
    indicators: (list 15 (string-ascii 64)),
    severity-weight: uint,
    detection-count: uint,
    created-by: principal,
    created-at: uint,
    is-active: bool
  }
)

;; Product blacklist for known fraudulent items
(define-map product-blacklist
  { product-id: uint }
  {
    blacklisted-by: principal,
    reason: (string-ascii 128),
    evidence-hash: (buff 32),
    blacklist-timestamp: uint,
    severity: (string-ascii 16),
    confirmed-fraud: bool,
    appeals-count: uint
  }
)

;; Manufacturer/Supplier risk profiles
(define-map entity-risk-profiles
  { entity-id: (buff 32) }
  {
    entity-type: (string-ascii 32),
    risk-score: uint,
    fraud-incidents: uint,
    total-products: uint,
    last-incident: uint,
    risk-level: (string-ascii 16),
    monitoring-status: (string-ascii 16)
  }
)

;; Real-time fraud alerts
(define-map fraud-alerts
  { product-id: uint, alert-type: (string-ascii 32) }
  {
    triggered-by: principal,
    alert-timestamp: uint,
    severity: uint,
    message: (string-ascii 256),
    auto-generated: bool,
    acknowledged: bool,
    resolved: bool
  }
)

;; Fraud prevention rules engine
(define-map prevention-rules
  { rule-id: uint }
  {
    rule-name: (string-ascii 64),
    conditions: (list 10 (string-ascii 128)),
    actions: (list 5 (string-ascii 64)),
    priority: uint,
    created-by: principal,
    is-active: bool,
    trigger-count: uint
  }
)

;; Cross-reference data with TrustScan verifications
(define-map verification-cross-check
  { product-id: uint }
  {
    trustscan-verifications: uint,
    fraud-analyses: uint,
    consistency-score: uint,
    last-cross-check: uint,
    discrepancies-found: uint,
    overall-trust-score: uint
  }
)

;; Read-only functions

;; Get fraud analyzer information
(define-read-only (get-fraud-analyzer (analyzer principal))
  (map-get? fraud-analyzers { analyzer: analyzer })
)

;; Get fraud analysis details
(define-read-only (get-fraud-analysis (analysis-id uint))
  (map-get? fraud-analyses { analysis-id: analysis-id })
)

;; Get fraud pattern information
(define-read-only (get-fraud-pattern (pattern-id uint))
  (map-get? fraud-patterns { pattern-id: pattern-id })
)

;; Check if product is blacklisted
(define-read-only (is-product-blacklisted (product-id uint))
  (is-some (map-get? product-blacklist { product-id: product-id }))
)

;; Get entity risk profile
(define-read-only (get-entity-risk-profile (entity-id (buff 32)))
  (map-get? entity-risk-profiles { entity-id: entity-id })
)

;; Get product fraud score (simple lookup by product-id)
(define-read-only (get-product-fraud-score (product-id uint))
  (match (map-get? verification-cross-check { product-id: product-id })
    cross-check 
    (some { 
      fraud-score: (get overall-trust-score cross-check),
      last-analysis: (get last-cross-check cross-check),
      total-analyses: (get fraud-analyses cross-check)
    })
    none
  )
)

;; Calculate comprehensive fraud risk
(define-read-only (calculate-fraud-risk (product-id uint))
  (let (
    (blacklist-status (is-product-blacklisted product-id))
    (cross-check (map-get? verification-cross-check { product-id: product-id }))
  )
    {
      fraud-score: (match cross-check check (get overall-trust-score check) u0),
      is-blacklisted: blacklist-status,
      risk-level: (if blacklist-status "HIGH" 
        (match cross-check 
          check 
          (if (>= (get overall-trust-score check) (var-get fraud-threshold)) "HIGH" "LOW")
          "UNKNOWN"
        )
      ),
      trust-score: (match cross-check check (get overall-trust-score check) u50),
      recommendation: (if blacklist-status 
        "REJECT" 
        (match cross-check 
          check 
          (if (>= (get overall-trust-score check) (var-get fraud-threshold)) "HIGH_RISK" "ACCEPTABLE")
          "INSUFFICIENT_DATA"
        )
      )
    }
  )
)

;; Get contract statistics
(define-read-only (get-contract-stats)
  {
    total-analyses: (var-get total-analyses),
    fraud-cases-detected: (var-get fraud-cases-detected),
    fraud-threshold: (var-get fraud-threshold),
    contract-active: (var-get contract-active),
    next-analysis-id: (var-get next-analysis-id),
    next-pattern-id: (var-get next-pattern-id)
  }
)

;; Check analyzer authorization
(define-read-only (is-analyzer-authorized (analyzer principal))
  (match (map-get? fraud-analyzers { analyzer: analyzer })
    analyzer-data (get is-active analyzer-data)
    false
  )
)

;; Public functions

;; Register fraud analyzer
(define-public (register-fraud-analyzer (analyzer principal) (name (string-ascii 64)))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (asserts! (var-get contract-active) ERR-CONTRACT-PAUSED)
    (asserts! (is-none (map-get? fraud-analyzers { analyzer: analyzer })) ERR-INVALID-ANALYZER)
    
    (map-set fraud-analyzers
      { analyzer: analyzer }
      {
        name: name,
        reputation-score: u75,
        analyses-performed: u0,
        accuracy-rate: u0,
        authorized-at: stacks-block-height,
        is-active: true
      }
    )
    
    (ok analyzer)
  )
)

;; Perform fraud analysis
(define-public (perform-fraud-analysis 
  (product-id uint)
  (fraud-score uint)
  (risk-level (string-ascii 16))
  (factors-detected (list 10 (string-ascii 32)))
  (confidence-level uint)
  (verification-hash (buff 32))
)
  (let (
    (analysis-id (var-get next-analysis-id))
    (analyzer-data (unwrap! (map-get? fraud-analyzers { analyzer: tx-sender }) ERR-NOT-AUTHORIZED))
  )
    (asserts! (var-get contract-active) ERR-CONTRACT-PAUSED)
    (asserts! (get is-active analyzer-data) ERR-NOT-AUTHORIZED)
    (asserts! (<= fraud-score u100) ERR-INVALID-THRESHOLD)
    (asserts! (<= confidence-level u100) ERR-INVALID-THRESHOLD)
    
    ;; Record the analysis
    (map-set fraud-analyses
      { analysis-id: analysis-id }
      {
        product-id: product-id,
        analyzer: tx-sender,
        fraud-score: fraud-score,
        risk-level: risk-level,
        analysis-timestamp: stacks-block-height,
        factors-detected: factors-detected,
        confidence-level: confidence-level,
        verification-hash: verification-hash,
        status: "ACTIVE"
      }
    )
    
    ;; Update analyzer statistics
    (map-set fraud-analyzers
      { analyzer: tx-sender }
      (merge analyzer-data {
        analyses-performed: (+ (get analyses-performed analyzer-data) u1)
      })
    )
    
    ;; Update cross-check data
    (map-set verification-cross-check
      { product-id: product-id }
      (merge 
        (default-to {
          trustscan-verifications: u0,
          fraud-analyses: u0,
          consistency-score: u50,
          last-cross-check: stacks-block-height,
          discrepancies-found: u0,
          overall-trust-score: u50
        } (map-get? verification-cross-check { product-id: product-id }))
        {
          fraud-analyses: (+ (default-to u0 (get fraud-analyses (map-get? verification-cross-check { product-id: product-id }))) u1),
          last-cross-check: stacks-block-height,
          overall-trust-score: (if (>= fraud-score (var-get fraud-threshold)) u25 u75)
        }
      )
    )
    
    ;; Generate alert if fraud threshold exceeded
    (if (>= fraud-score (var-get fraud-threshold))
      (begin
        (map-set fraud-alerts
          { product-id: product-id, alert-type: "HIGH_FRAUD_SCORE" }
          {
            triggered-by: tx-sender,
            alert-timestamp: stacks-block-height,
            severity: fraud-score,
            message: "Product exceeded fraud threshold",
            auto-generated: true,
            acknowledged: false,
            resolved: false
          }
        )
        (var-set fraud-cases-detected (+ (var-get fraud-cases-detected) u1))
      )
      true
    )
    
    ;; Update global statistics
    (var-set next-analysis-id (+ analysis-id u1))
    (var-set total-analyses (+ (var-get total-analyses) u1))
    
    (ok {
      analysis-id: analysis-id,
      fraud-score: fraud-score,
      risk-level: risk-level,
      alert-generated: (>= fraud-score (var-get fraud-threshold))
    })
  )
)

;; Add fraud pattern
(define-public (add-fraud-pattern 
  (pattern-type (string-ascii 32))
  (description (string-ascii 256))
  (indicators (list 15 (string-ascii 64)))
  (severity-weight uint)
)
  (let (
    (pattern-id (var-get next-pattern-id))
  )
    (asserts! (var-get contract-active) ERR-CONTRACT-PAUSED)
    (asserts! (is-analyzer-authorized tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (<= severity-weight u100) ERR-INVALID-THRESHOLD)
    
    (map-set fraud-patterns
      { pattern-id: pattern-id }
      {
        pattern-type: pattern-type,
        description: description,
        indicators: indicators,
        severity-weight: severity-weight,
        detection-count: u0,
        created-by: tx-sender,
        created-at: stacks-block-height,
        is-active: true
      }
    )
    
    (var-set next-pattern-id (+ pattern-id u1))
    (ok pattern-id)
  )
)

;; Blacklist product
(define-public (blacklist-product 
  (product-id uint)
  (reason (string-ascii 128))
  (evidence-hash (buff 32))
  (severity (string-ascii 16))
)
  (begin
    (asserts! (var-get contract-active) ERR-CONTRACT-PAUSED)
    (asserts! (is-analyzer-authorized tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? product-blacklist { product-id: product-id })) ERR-BLACKLIST-EXISTS)
    
    (map-set product-blacklist
      { product-id: product-id }
      {
        blacklisted-by: tx-sender,
        reason: reason,
        evidence-hash: evidence-hash,
        blacklist-timestamp: stacks-block-height,
        severity: severity,
        confirmed-fraud: true,
        appeals-count: u0
      }
    )
    
    ;; Generate critical alert
    (map-set fraud-alerts
      { product-id: product-id, alert-type: "PRODUCT_BLACKLISTED" }
      {
        triggered-by: tx-sender,
        alert-timestamp: stacks-block-height,
        severity: u100,
        message: reason,
        auto-generated: false,
        acknowledged: false,
        resolved: false
      }
    )
    
    (ok product-id)
  )
)

;; Update entity risk profile
(define-public (update-entity-risk-profile 
  (entity-id (buff 32))
  (entity-type (string-ascii 32))
  (risk-score uint)
  (fraud-incidents uint)
  (total-products uint)
)
  (begin
    (asserts! (var-get contract-active) ERR-CONTRACT-PAUSED)
    (asserts! (is-analyzer-authorized tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (<= risk-score u100) ERR-INVALID-THRESHOLD)
    
    (map-set entity-risk-profiles
      { entity-id: entity-id }
      {
        entity-type: entity-type,
        risk-score: risk-score,
        fraud-incidents: fraud-incidents,
        total-products: total-products,
        last-incident: stacks-block-height,
        risk-level: (if (>= risk-score u70) "HIGH" (if (>= risk-score u40) "MEDIUM" "LOW")),
        monitoring-status: "ACTIVE"
      }
    )
    
    (ok entity-id)
  )
)

;; Acknowledge fraud alert
(define-public (acknowledge-alert (product-id uint) (alert-type (string-ascii 32)))
  (let (
    (alert-data (unwrap! (map-get? fraud-alerts { product-id: product-id, alert-type: alert-type }) ERR-PRODUCT-NOT-FOUND))
  )
    (asserts! (var-get contract-active) ERR-CONTRACT-PAUSED)
    (asserts! (is-analyzer-authorized tx-sender) ERR-NOT-AUTHORIZED)
    
    (map-set fraud-alerts
      { product-id: product-id, alert-type: alert-type }
      (merge alert-data { acknowledged: true })
    )
    
    (ok true)
  )
)

;; Cross-verify with TrustScan data
(define-public (cross-verify-with-trustscan (product-id uint) (trustscan-score uint))
  (let (
    (existing-check (map-get? verification-cross-check { product-id: product-id }))
  )
    (asserts! (var-get contract-active) ERR-CONTRACT-PAUSED)
    (asserts! (is-some (var-get trustscan-contract)) ERR-INSUFFICIENT-DATA)
    
    ;; Simple consistency calculation based on trustscan score
    (let (
      (current-trust-score (default-to u50 (get overall-trust-score existing-check)))
      (score-diff (if (> current-trust-score trustscan-score) 
        (- current-trust-score trustscan-score) 
        (- trustscan-score current-trust-score)))
      (consistency-score (if (<= score-diff u20) u90 (if (<= score-diff u40) u60 u30)))
    )
      (map-set verification-cross-check
        { product-id: product-id }
        (merge 
          (default-to {
            trustscan-verifications: u0,
            fraud-analyses: u0,
            consistency-score: u50,
            last-cross-check: stacks-block-height,
            discrepancies-found: u0,
            overall-trust-score: u50
          } existing-check)
          {
            trustscan-verifications: (+ (default-to u0 (get trustscan-verifications existing-check)) u1),
            consistency-score: consistency-score,
            last-cross-check: stacks-block-height,
            discrepancies-found: (if (< consistency-score u70) 
              (+ (default-to u0 (get discrepancies-found existing-check)) u1)
              (default-to u0 (get discrepancies-found existing-check))
            ),
            overall-trust-score: (/ (+ consistency-score trustscan-score) u2)
          }
        )
      )
      
      (ok consistency-score)
    )
  )
)

;; Admin functions

;; Set TrustScan contract address
(define-public (set-trustscan-contract (contract-address principal))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (var-set trustscan-contract (some contract-address))
    (ok contract-address)
  )
)

;; Update fraud threshold
(define-public (update-fraud-threshold (new-threshold uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (asserts! (<= new-threshold u100) ERR-INVALID-THRESHOLD)
    (var-set fraud-threshold new-threshold)
    (ok new-threshold)
  )
)

;; Deactivate analyzer
(define-public (deactivate-analyzer (analyzer principal))
  (let (
    (analyzer-data (unwrap! (map-get? fraud-analyzers { analyzer: analyzer }) ERR-INVALID-ANALYZER))
  )
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    
    (map-set fraud-analyzers
      { analyzer: analyzer }
      (merge analyzer-data { is-active: false })
    )
    
    (ok analyzer)
  )
)

;; Emergency pause
(define-public (pause-contract)
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (var-set contract-active false)
    (ok true)
  )
)

;; Resume contract
(define-public (resume-contract)
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (var-set contract-active true)
    (ok true)
  )
)

;; Remove from blacklist (appeal process)
(define-public (remove-from-blacklist (product-id uint))
  (let (
    (blacklist-data (unwrap! (map-get? product-blacklist { product-id: product-id }) ERR-PRODUCT-NOT-FOUND))
  )
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    
    (map-delete product-blacklist { product-id: product-id })
    
    ;; Generate alert for removal
    (map-set fraud-alerts
      { product-id: product-id, alert-type: "BLACKLIST_REMOVED" }
      {
        triggered-by: tx-sender,
        alert-timestamp: stacks-block-height,
        severity: u50,
        message: "Product removed from blacklist",
        auto-generated: false,
        acknowledged: false,
        resolved: true
      }
    )
    
    (ok product-id)
  )
)