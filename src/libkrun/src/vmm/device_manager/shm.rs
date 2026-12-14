use std::collections::BTreeMap;
use std::sync::Arc;

use arch::ArchMemoryInfo;
use vm_memory::mmap::FromRangesError;
use vm_memory::region::GuestRegionCollectionError;
use vm_memory::{GuestAddress, GuestMemoryMmap, GuestRegionMmap};

#[allow(unused)]
#[derive(Debug)]
pub enum Error {
    OutOfSpace,
    Mapping(FromRangesError),
}

pub struct ShmManager {
    next_guest_addr: u64,
    page_size: usize,
    regions: BTreeMap<(usize, u8), Arc<GuestRegionMmap>>,
}

impl ShmManager {
    pub fn new(info: &ArchMemoryInfo) -> ShmManager {
        Self {
            next_guest_addr: info.shm_start_addr,
            page_size: info.page_size,
            regions: BTreeMap::new(),
        }
    }

    pub fn regions(&self) -> impl Iterator<Item = &Arc<GuestRegionMmap>> {
        self.regions.values()
    }

    pub fn hypervisor_memory(
        &self,
        ram: &GuestMemoryMmap,
    ) -> Result<GuestMemoryMmap, GuestRegionCollectionError> {
        self.regions().try_fold(ram.clone(), |mem, region| {
            mem.insert_region(Arc::clone(region))
        })
    }

    pub fn region(&self, device: usize, id: u8) -> Option<&Arc<GuestRegionMmap>> {
        self.regions.get(&(device, id))
    }

    pub fn create_region(&mut self, device: usize, id: u8, size: usize) -> Result<(), Error> {
        let size = size
            .checked_next_multiple_of(self.page_size)
            .ok_or(Error::OutOfSpace)?;
        let next_guest_addr = self
            .next_guest_addr
            .checked_add(size as u64)
            .ok_or(Error::OutOfSpace)?;
        let region = GuestRegionMmap::from_range(GuestAddress(self.next_guest_addr), size, None)
            .map_err(Error::Mapping)?;
        self.next_guest_addr = next_guest_addr;
        self.regions.insert((device, id), Arc::new(region));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_region_rejects_an_overflowing_guest_address() {
        let info = ArchMemoryInfo {
            shm_start_addr: u64::MAX - 0xfff,
            page_size: 0x1000,
            ..Default::default()
        };
        let mut shm = ShmManager::new(&info);

        assert!(matches!(shm.create_region(0, 0, 1), Err(Error::OutOfSpace)));
        assert_eq!(shm.next_guest_addr, info.shm_start_addr);
    }
}
