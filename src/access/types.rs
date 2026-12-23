pub enum AuthzDecision {
    Allow { device: String },
    AllowUnknown,
    Deny(DenyReason),
}

pub enum DenyReason {
    NoCertificate,
    NotAllowed { device: String, host: String },
    NoLongerValid { device: String },
    Unknown,
}
