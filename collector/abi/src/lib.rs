#![no_std]

pub const SCHEMA_VERSION: u16 = 1;
pub const IPV4: u8 = 4;
pub const IPV6: u8 = 6;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const INGRESS: u8 = 1;
pub const EGRESS: u8 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MetadataEvent {
    pub schema_version: u16,
    pub address_family: u8,
    pub transport: u8,
    pub direction: u8,
    pub reserved: [u8; 3],
    pub monotonic_ns: u64,
    pub pid: u32,
    pub tid: u32,
    pub cgroup_id: u64,
    pub local_port: u16,
    pub remote_port: u16,
    pub byte_count: u64,
    pub correlation_id: [u8; 16],
}

impl MetadataEvent {
    pub const fn is_valid(&self) -> bool {
        self.schema_version == SCHEMA_VERSION
            && (self.address_family == IPV4 || self.address_family == IPV6)
            && (self.transport == TCP || self.transport == UDP)
            && (self.direction == INGRESS || self.direction == EGRESS)
            && self.reserved[0] == 0
            && self.reserved[1] == 0
            && self.reserved[2] == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_event_is_valid() {
        let event = MetadataEvent {
            schema_version: SCHEMA_VERSION,
            address_family: IPV4,
            transport: TCP,
            direction: INGRESS,
            monotonic_ns: 1,
            pid: 2,
            tid: 3,
            cgroup_id: 0,
            local_port: 443,
            remote_port: 50_000,
            byte_count: 64,
            correlation_id: [7; 16],
            ..MetadataEvent::default()
        };
        assert!(event.is_valid());
    }

    #[test]
    fn metadata_event_rejects_unknown_schema_and_protocol_values() {
        let mut event = MetadataEvent {
            schema_version: SCHEMA_VERSION,
            address_family: IPV6,
            transport: UDP,
            direction: EGRESS,
            ..MetadataEvent::default()
        };
        assert!(event.is_valid());
        event.schema_version = 2;
        assert!(!event.is_valid());
        event.schema_version = SCHEMA_VERSION;
        event.transport = 255;
        assert!(!event.is_valid());
    }
}
