pub enum AuthzDecision {
    Allow { device: String, groups: Vec<String> },
    AllowUnknown,
    Deny(DenyReason),
}

pub enum DenyReason {
    NoCertificate,
    NotAllowed { device: String, host: String },
    NoLongerValid { device: String },
    Unknown,
}
