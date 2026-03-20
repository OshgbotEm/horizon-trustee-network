;; horizon-trustee-network

;; Core system response codes
(define-constant STATUS_ENTRY_NOT_FOUND (err u301))
(define-constant STATUS_ENTRY_DUPLICATE (err u302))
(define-constant STATUS_TITLE_MALFORMED (err u303))
(define-constant STATUS_WEIGHT_OUT_OF_RANGE (err u304))
(define-constant STATUS_ACCESS_FORBIDDEN (err u305))
(define-constant STATUS_POSITION_ERROR (err u306))
(define-constant STATUS_FEATURE_DISABLED (err u307))
(define-constant STATUS_READ_BLOCKED (err u308))
(define-constant STATUS_TOKEN_INVALID (err u309))
(define-constant STATUS_PRINCIPAL_REJECTED (err u310))
(define-constant STATUS_MARKER_COLLISION (err u311))
(define-constant STATUS_MARKER_ABSENT (err u312))

;; System administrator designation
(define-constant SUPREME_AUTHORITY tx-sender)

;; Global registry increment tracker
(define-data-var entry-id-tracker uint u0)

;; Core registry storage vault
(define-map heritage-entry-store
  { entry-id: uint }
  {
    entry-title: (string-ascii 64),
    controller: principal,
    weight-metric: uint,
    creation-height: uint,
    position-code: (string-ascii 32),
    description-field: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

;; User marker repository
(define-map marker-repository
  { controller: principal, entry-id: uint }
  {
    marker-created: uint,
    marker-modified: uint
  }
)

;; Access control registry
(define-map access-control-store
  { entry-id: uint, viewer-address: principal }
  { 
    read-enabled: bool,
    grantor-address: principal,
    grant-height: uint
  }
)

;; Modify existing entry attributes
(define-public (modify-entry-attributes (entry-id uint) (title (string-ascii 64)) (weight uint) 
                                         (position (string-ascii 32)) (description (string-ascii 128)) 
                                         (tags (list 10 (string-ascii 32))))
  (let
    (
      (entry-record (unwrap! (map-get? heritage-entry-store { entry-id: entry-id }) STATUS_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-present? entry-id) STATUS_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get controller entry-record) tx-sender) STATUS_ACCESS_FORBIDDEN)
    (asserts! (> (len title) u0) STATUS_TITLE_MALFORMED)
    (asserts! (< (len title) u65) STATUS_TITLE_MALFORMED)
    (asserts! (weight-within-bounds? weight) STATUS_WEIGHT_OUT_OF_RANGE)
    (asserts! (> (len position) u0) STATUS_POSITION_ERROR)
    (asserts! (< (len position) u33) STATUS_POSITION_ERROR)
    (asserts! (> (len description) u0) STATUS_TITLE_MALFORMED)
    (asserts! (< (len description) u129) STATUS_TITLE_MALFORMED)
    (asserts! (tag-collection-valid? tags) STATUS_TITLE_MALFORMED)

    (map-set heritage-entry-store
      { entry-id: entry-id }
      (merge entry-record { 
        entry-title: title, 
        weight-metric: weight, 
        position-code: position, 
        description-field: description, 
        tag-collection: tags 
      })
    )
    (ok true)
  )
)

;; Enable read access for external viewer
(define-public (enable-viewer-access (entry-id uint) (viewer principal))
  (let
    (
      (entry-record (unwrap! (map-get? heritage-entry-store { entry-id: entry-id }) STATUS_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-present? entry-id) STATUS_ENTRY_NOT_FOUND)
    (asserts! (controller-matches? entry-id tx-sender) STATUS_ACCESS_FORBIDDEN)
    (asserts! (not (is-eq viewer tx-sender)) STATUS_TOKEN_INVALID)

    (map-set access-control-store
      { entry-id: entry-id, viewer-address: viewer }
      { 
        read-enabled: true,
        grantor-address: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Disable read access for viewer
(define-public (disable-viewer-access (entry-id uint) (viewer principal))
  (let
    (
      (entry-record (unwrap! (map-get? heritage-entry-store { entry-id: entry-id }) STATUS_ENTRY_NOT_FOUND))
      (access-record (unwrap! (map-get? access-control-store { entry-id: entry-id, viewer-address: viewer }) STATUS_ACCESS_FORBIDDEN))
    )
    (asserts! (entry-present? entry-id) STATUS_ENTRY_NOT_FOUND)
    (asserts! (controller-matches? entry-id tx-sender) STATUS_ACCESS_FORBIDDEN)
    (asserts! (not (is-eq viewer tx-sender)) STATUS_TOKEN_INVALID)

    (map-delete access-control-store { entry-id: entry-id, viewer-address: viewer })

    (if (marker-exists-for-user? entry-id viewer)
      (map-delete marker-repository { controller: viewer, entry-id: entry-id })
      true
    )
    (ok true)
  )
)

;; Register entry in user markers
(define-public (register-marker (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? heritage-entry-store { entry-id: entry-id }) STATUS_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-present? entry-id) STATUS_ENTRY_NOT_FOUND)
    (asserts! (read-access-granted? entry-id tx-sender) STATUS_READ_BLOCKED)
    (asserts! (not (marker-exists-for-user? entry-id tx-sender)) STATUS_MARKER_COLLISION)

    (map-insert marker-repository
      { controller: tx-sender, entry-id: entry-id }
      {
        marker-created: block-height,
        marker-modified: block-height
      }
    )
    (ok true)
  )
)

;; Validate complete entry structure
(define-public (validate-entry-structure (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? heritage-entry-store { entry-id: entry-id }) STATUS_ENTRY_NOT_FOUND))
      (controller-access (map-get? access-control-store { entry-id: entry-id, viewer-address: (get controller entry-record) }))
    )
    (asserts! (entry-present? entry-id) STATUS_ENTRY_NOT_FOUND)
    (asserts! (controller-matches? entry-id tx-sender) STATUS_ACCESS_FORBIDDEN)

    (asserts! (is-some controller-access) STATUS_READ_BLOCKED)
    (asserts! (and (> (len (get entry-title entry-record)) u0) (< (len (get entry-title entry-record)) u65)) STATUS_TITLE_MALFORMED)
    (asserts! (weight-within-bounds? (get weight-metric entry-record)) STATUS_WEIGHT_OUT_OF_RANGE)
    (asserts! (and (> (len (get position-code entry-record)) u0) (< (len (get position-code entry-record)) u33)) STATUS_POSITION_ERROR)
    (asserts! (and (> (len (get description-field entry-record)) u0) (< (len (get description-field entry-record)) u129)) STATUS_TITLE_MALFORMED)
    (asserts! (tag-collection-valid? (get tag-collection entry-record)) STATUS_TITLE_MALFORMED)

    (ok true)
  )
)


;; Validate principal is not burn address
(define-private (principal-acceptable? (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Validate individual tag structure
(define-private (tag-structure-valid? (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validate complete tag collection
(define-private (tag-collection-valid? (tag-collection (list 10 (string-ascii 32))))
  (and
    (> (len tag-collection) u0)
    (<= (len tag-collection) u10)
    (is-eq (len (filter tag-structure-valid? tag-collection)) (len tag-collection))
  )
)

;; Validate weight metric boundaries
(define-private (weight-within-bounds? (weight uint))
  (and (> weight u0) (< weight u1000000000))
)

;; Lookup weight metric for entry
(define-private (lookup-weight (entry-id uint))
  (default-to u0 
    (get weight-metric 
      (map-get? heritage-entry-store { entry-id: entry-id })
    )
  )
)

;; Verify entry presence in store
(define-private (entry-present? (entry-id uint))
  (is-some (map-get? heritage-entry-store { entry-id: entry-id }))
)

;; Confirm controller authority for entry
(define-private (controller-matches? (entry-id uint) (controller principal))
  (match (map-get? heritage-entry-store { entry-id: entry-id })
    entry-record (is-eq (get controller entry-record) controller)
    false
  )
)

;; Determine read access eligibility
(define-private (read-access-granted? (entry-id uint) (viewer principal))
  (match (map-get? access-control-store { entry-id: entry-id, viewer-address: viewer })
    access-record (get read-enabled access-record)
    false
  )
)

;; Check marker existence for user
(define-private (marker-exists-for-user? (entry-id uint) (controller principal))
  (is-some (map-get? marker-repository { controller: controller, entry-id: entry-id }))
)

;; Initialize new heritage entry
(define-public (initialize-entry (title (string-ascii 64)) (weight uint) (position (string-ascii 32)) 
                                  (description (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get entry-id-tracker) u1))
    )
    (asserts! (> (len title) u0) STATUS_TITLE_MALFORMED)
    (asserts! (< (len title) u65) STATUS_TITLE_MALFORMED)
    (asserts! (weight-within-bounds? weight) STATUS_WEIGHT_OUT_OF_RANGE)
    (asserts! (> (len position) u0) STATUS_POSITION_ERROR)
    (asserts! (< (len position) u33) STATUS_POSITION_ERROR)
    (asserts! (> (len description) u0) STATUS_TITLE_MALFORMED)
    (asserts! (< (len description) u129) STATUS_TITLE_MALFORMED)
    (asserts! (tag-collection-valid? tags) STATUS_TITLE_MALFORMED)

    (map-insert heritage-entry-store
      { entry-id: next-id }
      {
        entry-title: title,
        controller: tx-sender,
        weight-metric: weight,
        creation-height: block-height,
        position-code: position,
        description-field: description,
        tag-collection: tags
      }
    )

    (map-insert access-control-store
      { entry-id: next-id, viewer-address: tx-sender }
      { 
        read-enabled: true,
        grantor-address: tx-sender,
        grant-height: block-height
      }
    )

    (var-set entry-id-tracker next-id)
    (ok next-id)
  )
)


;; Record activity trail
(define-public (record-activity-trail (entry-id uint) (activity-label (string-ascii 32)) (activity-notes (string-ascii 96)))
  (let
    (
      (entry-record (unwrap! (map-get? heritage-entry-store { entry-id: entry-id }) STATUS_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-present? entry-id) STATUS_ENTRY_NOT_FOUND)
    (asserts! (read-access-granted? entry-id tx-sender) STATUS_READ_BLOCKED)
    (asserts! (> (len activity-label) u0) STATUS_TITLE_MALFORMED)
    (asserts! (< (len activity-label) u33) STATUS_TITLE_MALFORMED)
    (asserts! (> (len activity-notes) u0) STATUS_TITLE_MALFORMED)
    (asserts! (< (len activity-notes) u97) STATUS_TITLE_MALFORMED)

    (map-set access-control-store
      { entry-id: entry-id, viewer-address: tx-sender }
      { 
        read-enabled: true,
        grantor-address: tx-sender,
        grant-height: block-height
      }
    )

    (ok block-height)
  )
)

;; Execute layered authentication check
(define-public (execute-layered-authentication (entry-id uint) (token uint) (operation-label (string-ascii 32)))
  (let
    (
      (entry-record (unwrap! (map-get? heritage-entry-store { entry-id: entry-id }) STATUS_ENTRY_NOT_FOUND))
      (access-record (unwrap! (map-get? access-control-store { entry-id: entry-id, viewer-address: tx-sender }) STATUS_READ_BLOCKED))
      (computed-hash (+ entry-id block-height (get weight-metric entry-record)))
    )
    (asserts! (entry-present? entry-id) STATUS_ENTRY_NOT_FOUND)
    (asserts! (read-access-granted? entry-id tx-sender) STATUS_READ_BLOCKED)
    (asserts! (> (len operation-label) u0) STATUS_TITLE_MALFORMED)
    (asserts! (< (len operation-label) u33) STATUS_TITLE_MALFORMED)
    (asserts! (> token u0) STATUS_TOKEN_INVALID)

    (asserts! (is-eq (mod computed-hash u1000) (mod token u1000)) STATUS_TOKEN_INVALID)

    (map-set access-control-store
      { entry-id: entry-id, viewer-address: tx-sender }
      (merge access-record { grant-height: block-height })
    )

    (ok computed-hash)
  )
)

;; Reassign controller to different principal
(define-public (reassign-controller (entry-id uint) (target-principal principal))
  (let
    (
      (entry-record (unwrap! (map-get? heritage-entry-store { entry-id: entry-id }) STATUS_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-present? entry-id) STATUS_ENTRY_NOT_FOUND)
    (asserts! (controller-matches? entry-id tx-sender) STATUS_ACCESS_FORBIDDEN)
    (asserts! (not (is-eq target-principal tx-sender)) STATUS_TOKEN_INVALID)
    (asserts! (principal-acceptable? target-principal) STATUS_PRINCIPAL_REJECTED)

    (map-set heritage-entry-store
      { entry-id: entry-id }
      (merge entry-record { controller: target-principal })
    )

    (map-set access-control-store
      { entry-id: entry-id, viewer-address: target-principal }
      {
        read-enabled: true,
        grantor-address: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Override controller via supreme authority
(define-public (override-controller-assignment (entry-id uint) (target-principal principal) (reason-text (string-ascii 64)))
  (let
    (
      (entry-record (unwrap! (map-get? heritage-entry-store { entry-id: entry-id }) STATUS_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender SUPREME_AUTHORITY) STATUS_ACCESS_FORBIDDEN)
    (asserts! (entry-present? entry-id) STATUS_ENTRY_NOT_FOUND)
    (asserts! (principal-acceptable? target-principal) STATUS_PRINCIPAL_REJECTED)
    (asserts! (> (len reason-text) u0) STATUS_TITLE_MALFORMED)
    (asserts! (< (len reason-text) u65) STATUS_TITLE_MALFORMED)
    (asserts! (not (is-eq target-principal (get controller entry-record))) STATUS_TOKEN_INVALID)

    (map-set heritage-entry-store
      { entry-id: entry-id }
      (merge entry-record { controller: target-principal })
    )

    (map-set access-control-store
      { entry-id: entry-id, viewer-address: target-principal }
      {
        read-enabled: true,
        grantor-address: SUPREME_AUTHORITY,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

