;; Resource-Syndicate

;; System response codes
(define-constant STATUS_RESOURCE_NOT_FOUND (err u301))
(define-constant STATUS_RESOURCE_DUPLICATE (err u302))
(define-constant STATUS_IDENTIFIER_MALFORMED (err u303))
(define-constant STATUS_METRIC_OUT_OF_RANGE (err u304))
(define-constant STATUS_UNAUTHORIZED_ACCESS (err u305))
(define-constant STATUS_COORDINATES_INVALID (err u306))
(define-constant STATUS_TRANSITION_FORBIDDEN (err u307))
(define-constant STATUS_PERMISSION_ABSENT (err u308))
(define-constant STATUS_VALIDATION_REJECTED (err u309))
(define-constant STATUS_PRINCIPAL_MALFORMED (err u310))
(define-constant STATUS_MONITOR_DUPLICATE (err u311))
(define-constant STATUS_MONITOR_NOT_FOUND (err u312))

;; Primary system administrator
(define-constant PROTOCOL_OVERSEER tx-sender)

;; Global resource identifier sequence
(define-data-var resource-sequence-tracker uint u0)

;; Resource registry storage
(define-map resource-registry
  { resource-id: uint }
  {
    descriptor-label: (string-ascii 64),
    custodian-principal: principal,
    magnitude-coefficient: uint,
    genesis-height: uint,
    spatial-coordinates: (string-ascii 32),
    descriptor-text: (string-ascii 128),
    classification-markers: (list 10 (string-ascii 32))
  }
)

;; Authorization matrix storage
(define-map authorization-matrix
  { resource-id: uint, authorized-principal: principal }
  { 
    authorization-status: bool,
    authorization-source: principal,
    authorization-height: uint
  }
)

;; Observation registry storage
(define-map observation-registry
  { observer-principal: principal, target-resource: uint }
  {
    observation-genesis: uint,
    observation-renewal: uint
  }
)

;; Validates individual classification marker format
(define-private (validate-marker-structure (marker (string-ascii 32)))
  (and 
    (> (len marker) u0)
    (< (len marker) u33)
  )
)

;; Validates complete classification marker set
(define-private (validate-marker-set (markers (list 10 (string-ascii 32))))
  (and
    (> (len markers) u0)
    (<= (len markers) u10)
    (is-eq (len (filter validate-marker-structure markers)) (len markers))
  )
)

;; Verifies principal address validity
(define-private (validate-principal-format (target-principal principal))
  (not (is-eq target-principal 'ST000000000000000000002AMW42H))
)

;; Confirms resource existence in registry
(define-private (resource-exists-check (resource-id uint))
  (is-some (map-get? resource-registry { resource-id: resource-id }))
)

;; Confirms custodian authority over resource
(define-private (validate-custodian-authority (resource-id uint) (candidate-principal principal))
  (match (map-get? resource-registry { resource-id: resource-id })
    resource-data (is-eq (get custodian-principal resource-data) candidate-principal)
    false
  )
)

;; Confirms authorization grant status
(define-private (verify-authorization-status (resource-id uint) (candidate-principal principal))
  (match (map-get? authorization-matrix { resource-id: resource-id, authorized-principal: candidate-principal })
    authorization-data (get authorization-status authorization-data)
    false
  )
)

;; Confirms observation subscription existence
(define-private (verify-observation-exists (resource-id uint) (observer-principal principal))
  (is-some (map-get? observation-registry { observer-principal: observer-principal, target-resource: resource-id }))
)

;; Retrieves authorization status for principal
(define-read-only (query-authorization-status (resource-id uint) (candidate-principal principal))
  (ok (verify-authorization-status resource-id candidate-principal))
)

;; Registers new resource in protocol
(define-public (register-new-resource 
  (label (string-ascii 64)) 
  (magnitude uint) 
  (coordinates (string-ascii 32)) 
  (description (string-ascii 128)) 
  (markers (list 10 (string-ascii 32))))
  (let
    (
      (next-resource-id (+ (var-get resource-sequence-tracker) u1))
    )
    (asserts! (> (len label) u0) STATUS_IDENTIFIER_MALFORMED)
    (asserts! (< (len label) u65) STATUS_IDENTIFIER_MALFORMED)
    (asserts! (> magnitude u0) STATUS_METRIC_OUT_OF_RANGE)
    (asserts! (< magnitude u1000000000) STATUS_METRIC_OUT_OF_RANGE)
    (asserts! (> (len coordinates) u0) STATUS_COORDINATES_INVALID)
    (asserts! (< (len coordinates) u33) STATUS_COORDINATES_INVALID)
    (asserts! (> (len description) u0) STATUS_IDENTIFIER_MALFORMED)
    (asserts! (< (len description) u129) STATUS_IDENTIFIER_MALFORMED)
    (asserts! (validate-marker-set markers) STATUS_IDENTIFIER_MALFORMED)

    (map-insert resource-registry
      { resource-id: next-resource-id }
      {
        descriptor-label: label,
        custodian-principal: tx-sender,
        magnitude-coefficient: magnitude,
        genesis-height: block-height,
        spatial-coordinates: coordinates,
        descriptor-text: description,
        classification-markers: markers
      }
    )
    (map-insert authorization-matrix
      { resource-id: next-resource-id, authorized-principal: tx-sender }
      { 
        authorization-status: true,
        authorization-source: tx-sender,
        authorization-height: block-height
      }
    )
    (var-set resource-sequence-tracker next-resource-id)
    (ok next-resource-id)
  )
)

;; Updates resource metadata and properties
(define-public (update-resource-metadata 
  (resource-id uint) 
  (revised-label (string-ascii 64)) 
  (revised-magnitude uint) 
  (revised-coordinates (string-ascii 32)) 
  (revised-description (string-ascii 128)) 
  (revised-markers (list 10 (string-ascii 32))))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (resource-exists-check resource-id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (is-eq (get custodian-principal resource-data) tx-sender) STATUS_UNAUTHORIZED_ACCESS)
    (asserts! (> (len revised-label) u0) STATUS_IDENTIFIER_MALFORMED)
    (asserts! (< (len revised-label) u65) STATUS_IDENTIFIER_MALFORMED)
    (asserts! (> revised-magnitude u0) STATUS_METRIC_OUT_OF_RANGE)
    (asserts! (< revised-magnitude u1000000000) STATUS_METRIC_OUT_OF_RANGE)
    (asserts! (> (len revised-coordinates) u0) STATUS_COORDINATES_INVALID)
    (asserts! (< (len revised-coordinates) u33) STATUS_COORDINATES_INVALID)
    (asserts! (> (len revised-description) u0) STATUS_IDENTIFIER_MALFORMED)
    (asserts! (< (len revised-description) u129) STATUS_IDENTIFIER_MALFORMED)
    (asserts! (validate-marker-set revised-markers) STATUS_IDENTIFIER_MALFORMED)

    (map-set resource-registry
      { resource-id: resource-id }
      (merge resource-data { 
        descriptor-label: revised-label, 
        magnitude-coefficient: revised-magnitude, 
        spatial-coordinates: revised-coordinates, 
        descriptor-text: revised-description, 
        classification-markers: revised-markers 
      })
    )
    (ok true)
  )
)

;; Transfers custodian authority to new principal
(define-public (transfer-custodian-authority (resource-id uint) (successor-principal principal))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (resource-exists-check resource-id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (validate-custodian-authority resource-id tx-sender) STATUS_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq successor-principal tx-sender)) STATUS_VALIDATION_REJECTED)
    (asserts! (validate-principal-format successor-principal) STATUS_PRINCIPAL_MALFORMED)

    (map-set resource-registry
      { resource-id: resource-id }
      (merge resource-data { custodian-principal: successor-principal })
    )
    (map-set authorization-matrix
      { resource-id: resource-id, authorized-principal: successor-principal }
      {
        authorization-status: true,
        authorization-source: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; Grants authorization to access resource
(define-public (grant-resource-authorization (resource-id uint) (recipient-principal principal))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (resource-exists-check resource-id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (validate-custodian-authority resource-id tx-sender) STATUS_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq recipient-principal tx-sender)) STATUS_VALIDATION_REJECTED)

    (map-set authorization-matrix
      { resource-id: resource-id, authorized-principal: recipient-principal }
      { 
        authorization-status: true,
        authorization-source: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; Revokes authorization from principal
(define-public (revoke-resource-authorization (resource-id uint) (target-principal principal))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_NOT_FOUND))
      (authorization-data (unwrap! (map-get? authorization-matrix { resource-id: resource-id, authorized-principal: target-principal }) STATUS_UNAUTHORIZED_ACCESS))
    )
    (asserts! (resource-exists-check resource-id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (validate-custodian-authority resource-id tx-sender) STATUS_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq target-principal tx-sender)) STATUS_VALIDATION_REJECTED)

    (map-delete authorization-matrix { resource-id: resource-id, authorized-principal: target-principal })
    (if (verify-observation-exists resource-id target-principal)
      (map-delete observation-registry { observer-principal: target-principal, target-resource: resource-id })
      true
    )
    (ok true)
  )
)

;; Establishes observation subscription for resource
(define-public (establish-observation-subscription (resource-id uint))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (resource-exists-check resource-id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (verify-authorization-status resource-id tx-sender) STATUS_PERMISSION_ABSENT)
    (asserts! (not (verify-observation-exists resource-id tx-sender)) STATUS_MONITOR_DUPLICATE)

    (map-insert observation-registry
      { observer-principal: tx-sender, target-resource: resource-id }
      {
        observation-genesis: block-height,
        observation-renewal: block-height
      }
    )
    (ok true)
  )
)

;; Executes integrity validation protocol
(define-public (execute-integrity-validation (resource-id uint))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_NOT_FOUND))
      (custodian-authorization (map-get? authorization-matrix { resource-id: resource-id, authorized-principal: (get custodian-principal resource-data) }))
    )
    (asserts! (resource-exists-check resource-id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (validate-custodian-authority resource-id tx-sender) STATUS_UNAUTHORIZED_ACCESS)
    (asserts! (is-some custodian-authorization) STATUS_PERMISSION_ABSENT)
    (asserts! (and (> (len (get descriptor-label resource-data)) u0) (< (len (get descriptor-label resource-data)) u65)) STATUS_IDENTIFIER_MALFORMED)
    (asserts! (and (> (get magnitude-coefficient resource-data) u0) (< (get magnitude-coefficient resource-data) u1000000000)) STATUS_METRIC_OUT_OF_RANGE)
    (asserts! (and (> (len (get spatial-coordinates resource-data)) u0) (< (len (get spatial-coordinates resource-data)) u33)) STATUS_COORDINATES_INVALID)
    (asserts! (and (> (len (get descriptor-text resource-data)) u0) (< (len (get descriptor-text resource-data)) u129)) STATUS_IDENTIFIER_MALFORMED)
    (asserts! (validate-marker-set (get classification-markers resource-data)) STATUS_IDENTIFIER_MALFORMED)
    (ok true)
  )
)

;; Processes verification challenge protocol
(define-public (process-verification-challenge 
  (resource-id uint) 
  (challenge-value uint) 
  (operation-identifier (string-ascii 32)))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_NOT_FOUND))
      (authorization-data (unwrap! (map-get? authorization-matrix { resource-id: resource-id, authorized-principal: tx-sender }) STATUS_PERMISSION_ABSENT))
      (computed-response (+ resource-id block-height (get magnitude-coefficient resource-data)))
    )
    (asserts! (resource-exists-check resource-id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (verify-authorization-status resource-id tx-sender) STATUS_PERMISSION_ABSENT)
    (asserts! (> (len operation-identifier) u0) STATUS_IDENTIFIER_MALFORMED)
    (asserts! (< (len operation-identifier) u33) STATUS_IDENTIFIER_MALFORMED)
    (asserts! (> challenge-value u0) STATUS_VALIDATION_REJECTED)
    (asserts! (is-eq (mod computed-response u1000) (mod challenge-value u1000)) STATUS_VALIDATION_REJECTED)

    (map-set authorization-matrix
      { resource-id: resource-id, authorized-principal: tx-sender }
      (merge authorization-data { authorization-height: block-height })
    )
    (ok computed-response)
  )
)

;; Records activity event for resource
(define-public (record-activity-event 
  (resource-id uint) 
  (event-classification (string-ascii 32)) 
  (event-metadata (string-ascii 96)))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (resource-exists-check resource-id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (verify-authorization-status resource-id tx-sender) STATUS_PERMISSION_ABSENT)
    (asserts! (> (len event-classification) u0) STATUS_IDENTIFIER_MALFORMED)
    (asserts! (< (len event-classification) u33) STATUS_IDENTIFIER_MALFORMED)
    (asserts! (> (len event-metadata) u0) STATUS_IDENTIFIER_MALFORMED)
    (asserts! (< (len event-metadata) u97) STATUS_IDENTIFIER_MALFORMED)

    (map-set authorization-matrix
      { resource-id: resource-id, authorized-principal: tx-sender }
      { 
        authorization-status: true,
        authorization-source: tx-sender,
        authorization-height: block-height
      }
    )
    (ok block-height)
  )
)

;; Administrative override for custodian reassignment
(define-public (override-custodian-assignment 
  (resource-id uint) 
  (designated-custodian principal) 
  (override-rationale (string-ascii 64)))
  (let
    (
      (resource-data (unwrap! (map-get? resource-registry { resource-id: resource-id }) STATUS_RESOURCE_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender PROTOCOL_OVERSEER) STATUS_UNAUTHORIZED_ACCESS)
    (asserts! (resource-exists-check resource-id) STATUS_RESOURCE_NOT_FOUND)
    (asserts! (validate-principal-format designated-custodian) STATUS_PRINCIPAL_MALFORMED)
    (asserts! (> (len override-rationale) u0) STATUS_IDENTIFIER_MALFORMED)
    (asserts! (< (len override-rationale) u65) STATUS_IDENTIFIER_MALFORMED)
    (asserts! (not (is-eq designated-custodian (get custodian-principal resource-data))) STATUS_VALIDATION_REJECTED)

    (map-set resource-registry
      { resource-id: resource-id }
      (merge resource-data { custodian-principal: designated-custodian })
    )
    (map-set authorization-matrix
      { resource-id: resource-id, authorized-principal: designated-custodian }
      {
        authorization-status: true,
        authorization-source: PROTOCOL_OVERSEER,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

