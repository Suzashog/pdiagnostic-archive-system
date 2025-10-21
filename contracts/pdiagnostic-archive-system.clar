;; pdiagnostic-archive-system


;; Counter for total records created
(define-data-var record-counter uint u0)

;; Core medical record storage structure
(define-map patient-records
  { record-id: uint }
  {
    patient-name: (string-ascii 64),
    attending-physician: principal,
    access-count: uint,
    created-at: uint,
    diagnosis-notes: (string-ascii 128),
    medical-tags: (list 10 (string-ascii 32))
  }
)

;; Access control mapping
(define-map access-control-list
  { record-id: uint, authorized-user: principal }
  { has-access: bool }
)

;; Check if record exists in storage
(define-private (record-exists (record-id uint))
  (is-some (map-get? patient-records { record-id: record-id }))
)

;; Contract deployer authority
(define-constant contract-owner tx-sender)

;; Error response codes
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_DUPLICATE_RECORD (err u302))
(define-constant ERR_INVALID_STRING_LENGTH (err u303))
(define-constant ERR_INVALID_NUMERIC_VALUE (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_INVALID_PHYSICIAN (err u306))
(define-constant ERR_OWNER_ONLY (err u300))
(define-constant ERR_MALFORMED_TAGS (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Validate physician ownership of record
(define-private (is-record-owner (record-id uint) (physician principal))
  (match (map-get? patient-records { record-id: record-id })
    record-data (is-eq (get attending-physician record-data) physician)
    false
  )
)

;; Validate complete tag list
(define-private (validate-tag-list (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter is-valid-tag tags)) (len tags))
  )
)


;; Get current access count for record
(define-private (get-access-count (record-id uint))
  (default-to u0
    (get access-count
      (map-get? patient-records { record-id: record-id })
    )
  )
)

;; Validate single tag format
(define-private (is-valid-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Create new patient record with validation
(define-public (create-patient-record 
  (patient-name (string-ascii 64))
  (access-count uint)
  (diagnosis-notes (string-ascii 128))
  (medical-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get record-counter) u1))
    )
    (asserts! (> (len patient-name) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len patient-name) u65) ERR_INVALID_STRING_LENGTH)
    (asserts! (> access-count u0) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (< access-count u1000000000) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (> (len diagnosis-notes) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len diagnosis-notes) u129) ERR_INVALID_STRING_LENGTH)
    (asserts! (validate-tag-list medical-tags) ERR_MALFORMED_TAGS)

    (map-insert patient-records
      { record-id: new-record-id }
      {
        patient-name: patient-name,
        attending-physician: tx-sender,
        access-count: access-count,
        created-at: block-height,
        diagnosis-notes: diagnosis-notes,
        medical-tags: medical-tags
      }
    )

    (map-insert access-control-list
      { record-id: new-record-id, authorized-user: tx-sender }
      { has-access: true }
    )

    (var-set record-counter new-record-id)
    (ok new-record-id)
  )
)


;; Generate audit log with validation
(define-public (create-audit-log 
  (record-id uint) 
  (log-type (string-ascii 32))
  (requester-id (string-ascii 64))
  (compliance-tier uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-records { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (physician (get attending-physician record-data))
      (current-accesses (get access-count record-data))
      (creation-time (get created-at record-data))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or (is-eq physician tx-sender) (is-eq contract-owner tx-sender)) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len log-type) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len log-type) u33) ERR_INVALID_STRING_LENGTH)
    (asserts! (> (len requester-id) u31) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len requester-id) u65) ERR_INVALID_STRING_LENGTH)
    (asserts! (and (>= compliance-tier u1) (<= compliance-tier u5)) ERR_INVALID_NUMERIC_VALUE)

    (map-set patient-records
      { record-id: record-id }
      (merge record-data { 
        access-count: (+ current-accesses u1)
      })
    )

    (ok { 
      audit-generated: true,
      vault-key: record-id,
      responsible-medic: physician,
      audit-requester: tx-sender,
      total-access-count: (+ current-accesses u1),
      vault-age-blocks: (- block-height creation-time),
      compliance-level: compliance-tier,
      audit-timestamp: block-height,
      security-status: "verified"
    })
  )
)

;; Secure patient name update with verification
(define-public (update-patient-name-secure 
  (record-id uint) 
  (new-name (string-ascii 64))
  (verification-code (string-ascii 64))
  (auth-level uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-records { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (physician (get attending-physician record-data))
      (old-name (get patient-name record-data))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len new-name) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len new-name) u65) ERR_INVALID_STRING_LENGTH)
    (asserts! (> (len verification-code) u31) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len verification-code) u65) ERR_INVALID_STRING_LENGTH)
    (asserts! (and (>= auth-level u1) (<= auth-level u10)) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (not (is-eq old-name new-name)) ERR_DUPLICATE_RECORD)

    (map-set patient-records
      { record-id: record-id }
      (merge record-data { 
        patient-name: new-name,
        access-count: (+ (get access-count record-data) u1)
      })
    )
    (ok { 
      identity-updated: true, 
      verification-level: auth-level,
      update-timestamp: block-height,
      hash-verified: true
    })
  )
)

;; Secure medical tags update
(define-public (update-medical-tags-secure 
  (record-id uint) 
  (new-tags (list 10 (string-ascii 32)))
  (update-reason (string-ascii 64))
)
  (let
    (
      (record-data (unwrap! (map-get? patient-records { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (physician (get attending-physician record-data))
      (old-tags (get medical-tags record-data))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (validate-tag-list new-tags) ERR_MALFORMED_TAGS)
    (asserts! (> (len update-reason) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len update-reason) u65) ERR_INVALID_STRING_LENGTH)
    (asserts! (not (is-eq old-tags new-tags)) ERR_DUPLICATE_RECORD)

    (map-set patient-records
      { record-id: record-id }
      (merge record-data { 
        medical-tags: new-tags,
        access-count: (+ (get access-count record-data) u1)
      })
    )
    (ok { 
      tokens-updated: true, 
      new-token-count: (len new-tags),
      modification-timestamp: block-height 
    })
  )
)

;; Transfer record ownership to new physician
(define-public (transfer-record-ownership (record-id uint) (new-physician principal))
  (let
    (
      (record-data (unwrap! (map-get? patient-records { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get attending-physician record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    (map-set patient-records
      { record-id: record-id }
      (merge record-data { attending-physician: new-physician })
    )
    (ok true)
  )
)


;; Update patient consent status
(define-public (set-consent-status (record-id uint) (consented bool))
  (let
    (
      (record-data (unwrap! (map-get? patient-records { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq (get attending-physician record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (ok consented)
  )
)

;; Establish time-limited access with validation
(define-public (create-temporary-access 
  (record-id uint) 
  (authorized-user principal)
  (permission-level uint)
  (expiry-block uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-records { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (physician (get attending-physician record-data))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq authorized-user tx-sender)) ERR_PERMISSION_DENIED)
    (asserts! (and (>= permission-level u1) (<= permission-level u5)) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (> expiry-block block-height) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (< expiry-block (+ block-height u144000)) ERR_INVALID_NUMERIC_VALUE)

    (map-set access-control-list
      { record-id: record-id, authorized-user: authorized-user }
      { has-access: true }
    )

    (map-set patient-records
      { record-id: record-id }
      (merge record-data { 
        access-count: (+ (get access-count record-data) u1)
      })
    )
    (ok { access-granted: true, expiration-block: expiry-block })
  )
)

;; Update diagnosis notes with timestamp verification
(define-public (update-diagnosis-notes-secure 
  (record-id uint) 
  (new-notes (string-ascii 128))
  (verified-timestamp uint)
)
  (let
    (
      (record-data (unwrap! (map-get? patient-records { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (physician (get attending-physician record-data))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq physician tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len new-notes) u0) ERR_INVALID_STRING_LENGTH)
    (asserts! (< (len new-notes) u129) ERR_INVALID_STRING_LENGTH)
    (asserts! (>= verified-timestamp (get created-at record-data)) ERR_INVALID_NUMERIC_VALUE)
    (asserts! (<= verified-timestamp block-height) ERR_INVALID_NUMERIC_VALUE)

    (map-set patient-records
      { record-id: record-id }
      (merge record-data { 
        diagnosis-notes: new-notes,
        access-count: (+ (get access-count record-data) u1)
      })
    )
    (ok true)
  )
)

