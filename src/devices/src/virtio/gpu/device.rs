use std::io::Write;
use std::mem::size_of;
use std::sync::Arc;

#[cfg(target_os = "macos")]
use crossbeam_channel::Sender;
use vm_memory::{ByteValued, GuestMemoryMmap};

use super::super::{
    ActivateError, ActivateResult, DeviceQueue, DeviceState, QueueConfig, VirtioDevice,
    VirtioShmRegion, fs::ExportTable,
};
use super::defs;
use super::defs::uapi;
use super::defs::uapi::virtio_gpu_config;
use super::display_events::DisplayEvents;
use super::virtio_gpu::GpuBackendConfig;
use super::worker::Worker;
use crate::virtio::InterruptTransport;
use krun_display::DisplayBackendFactory;
#[cfg(target_os = "macos")]
use utils::worker_message::WorkerMessage;

// Supported features.
pub(crate) const AVAIL_FEATURES: u64 = (1u64 << uapi::VIRTIO_F_VERSION_1)
    | (1u64 << uapi::VIRTIO_GPU_F_VIRGL)
    | (1u64 << uapi::VIRTIO_GPU_F_EDID)
    | (1u64 << uapi::VIRTIO_GPU_F_RESOURCE_UUID)
    | (1u64 << uapi::VIRTIO_GPU_F_RESOURCE_BLOB)
    | (1u64 << uapi::VIRTIO_GPU_F_CONTEXT_INIT)
    | (1u64 << uapi::VIRTIO_GPU_F_BLOB_ALIGNMENT);

const QUEUE_SIZE: u16 = 256;
static QUEUE_CONFIG: [QueueConfig; defs::NUM_QUEUES] =
    [QueueConfig::new(QUEUE_SIZE); defs::NUM_QUEUES];

/// A virtio GPU device. Its worker thread creates the display backend from
/// the factory `F` and keeps it there.
pub struct Gpu<F> {
    pub(crate) avail_features: u64,
    pub(crate) acked_features: u64,
    pub(crate) device_state: DeviceState,
    shm_region: Option<VirtioShmRegion>,
    num_capsets: u32,
    backend_config: Option<GpuBackendConfig>,
    #[cfg(target_os = "macos")]
    map_sender: Sender<WorkerMessage>,
    export_table: Option<ExportTable>,
    num_scanouts: u32,
    display_backend: Option<F>,
    blob_alignment: u32,
    display_events: Arc<DisplayEvents>,
}

impl<F: DisplayBackendFactory + 'static> Gpu<F> {
    pub fn new(
        backend_config: GpuBackendConfig,
        num_scanouts: u32,
        display_backend: F,
        #[cfg(target_os = "macos")] map_sender: Sender<WorkerMessage>,
    ) -> super::Result<Self> {
        Ok(Gpu {
            avail_features: AVAIL_FEATURES,
            acked_features: 0,
            device_state: DeviceState::Inactive,
            shm_region: None,
            num_capsets: backend_config.capset_mask.count_ones(),
            backend_config: Some(backend_config),
            #[cfg(target_os = "macos")]
            map_sender,
            export_table: None,
            num_scanouts,
            display_backend: Some(display_backend),
            display_events: Arc::default(),
            // Blobs are mapped into the guest in host pages, which can be
            // larger than the guest's (16 KiB on Apple silicon).
            blob_alignment: unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u32,
        })
    }

    pub fn id(&self) -> &str {
        defs::GPU_DEV_ID
    }

    pub fn set_shm_region(&mut self, shm_region: VirtioShmRegion) {
        debug!("virtio_gpu: set_shm_region");
        self.shm_region = Some(shm_region);
    }

    pub fn set_export_table(&mut self, export_table: ExportTable) {
        self.export_table = Some(export_table);
    }

    /*
    pub fn process_ctl(&mut self) -> bool {
        debug!("gpu: process_ctl()");
        let mem = match self.device_state {
            DeviceState::Activated(ref mem) => mem,
            // This should never happen, it's been already validated in the event handler.
            DeviceState::Inactive => unreachable!(),
        };

        let mut have_used = false;

        //while let Some(head) = self.queues[CTL_INDEX].pop(mem) {
        if let Some(head) = self.queues[CTL_INDEX].pop(mem) {
            let index = head.index;
            let mut written = 0;
            for desc in head.into_iter() {
                error!("gpu: process_ctl() unimplemented");
                self.queues[CTL_INDEX].go_to_previous_position();
                break;
            }

            have_used = true;
            self.queues[CTL_INDEX].add_used(mem, index, written);
        }

        have_used
    }

    pub fn process_cur(&mut self) -> bool {
        debug!("gpu: process_cur()");
        let mem = match self.device_state {
            DeviceState::Activated(ref mem) => mem,
            // This should never happen, it's been already validated in the event handler.
            DeviceState::Inactive => unreachable!(),
        };

        let mut have_used = false;

        while let Some(head) = self.queues[CTL_INDEX].pop(mem) {
            let index = head.index;
            let mut written = 0;
            for desc in head.into_iter() {
                error!("gpu: process_cur() unimplemented");
                self.queues[CTL_INDEX].go_to_previous_position();
                break;
            }

            have_used = true;
            self.queues[CTL_INDEX].add_used(mem, index, written);
        }

        have_used
    }
    */
}

impl<F: DisplayBackendFactory + 'static> VirtioDevice for Gpu<F> {
    fn avail_features(&self) -> u64 {
        self.avail_features
    }

    fn acked_features(&self) -> u64 {
        self.acked_features
    }

    fn set_acked_features(&mut self, acked_features: u64) {
        self.acked_features = acked_features
    }

    fn device_type(&self) -> u32 {
        uapi::VIRTIO_ID_GPU
    }

    fn device_name(&self) -> &str {
        "gpu"
    }

    fn queue_config(&self) -> &[QueueConfig] {
        &QUEUE_CONFIG
    }

    fn config_len(&self) -> Option<u32> {
        Some(size_of::<virtio_gpu_config>() as u32)
    }

    fn read_config(&self, offset: u64, mut data: &mut [u8]) {
        let config = virtio_gpu_config {
            events_read: self.display_events.pending(),
            events_clear: 0,
            num_scanouts: self.num_scanouts,
            num_capsets: self.num_capsets,
            blob_alignment: self.blob_alignment,
        };

        let config_slice = config.as_slice();
        let config_len = config_slice.len() as u64;
        if offset >= config_len {
            error!("Failed to read config space");
            return;
        }
        if let Some(end) = offset.checked_add(data.len() as u64) {
            // This write can't fail, offset and end are checked against config_len.
            data.write_all(&config_slice[offset as usize..std::cmp::min(end, config_len) as usize])
                .unwrap();
        }
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        // Only `events_clear` is writable: the guest acknowledges events by
        // writing back the bits it read.
        let events_clear = std::mem::offset_of!(virtio_gpu_config, events_clear) as u64;
        if offset == events_clear
            && let Ok(bits) = <[u8; 4]>::try_from(data)
        {
            if self.display_events.clear(u32::from_le_bytes(bits))
                && let DeviceState::Activated(_, interrupt) = &self.device_state
                && let Err(e) = interrupt.try_signal_config_change()
            {
                error!("gpu: cannot signal a display change: {e:?}");
            }
            return;
        }
        warn!(
            "gpu: guest driver attempted to write device config (offset={:x}, len={:x})",
            offset,
            data.len()
        );
    }

    fn activate(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: InterruptTransport,
        queues: Vec<DeviceQueue>,
    ) -> ActivateResult {
        let [control_q, _cursor_q]: [_; defs::NUM_QUEUES] = queues.try_into().map_err(|_| {
            error!(
                "Cannot perform activate. Expected {} queue(s)",
                defs::NUM_QUEUES
            );
            ActivateError::BadActivate
        })?;

        let shm_region = match self.shm_region.as_ref() {
            Some(s) => s.clone(),
            None => panic!("virtio_gpu: missing SHM region"),
        };

        let backend_config = self
            .backend_config
            .take()
            .ok_or(ActivateError::BadActivate)?;

        // cursor queue not used by worker
        let worker = Worker::new(
            control_q,
            mem.clone(),
            interrupt.clone(),
            shm_region,
            #[cfg(target_os = "macos")]
            self.map_sender.clone(),
            self.export_table.take(),
            self.num_scanouts,
            self.display_backend
                .take()
                .ok_or(ActivateError::BadActivate)?,
            self.display_events.clone(),
        );
        worker.run(backend_config);

        self.device_state = DeviceState::Activated(mem, interrupt);

        Ok(())
    }

    fn is_activated(&self) -> bool {
        self.device_state.is_activated()
    }

    fn shm_region(&self) -> Option<&VirtioShmRegion> {
        debug!("virtio_gpu: GET_shm_region");
        self.shm_region.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::display::NoopDisplayBackend;

    #[test]
    fn blob_alignment_offered() {
        let gpu = Gpu::new(
            GpuBackendConfig::default(),
            0,
            NoopDisplayBackend,
            #[cfg(target_os = "macos")]
            crossbeam_channel::unbounded().0,
        )
        .unwrap();
        assert_ne!(
            gpu.avail_features() & (1 << uapi::VIRTIO_GPU_F_BLOB_ALIGNMENT),
            0
        );
        let mut data = [0u8; 4];
        gpu.read_config(16, &mut data);
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u32;
        assert_eq!(u32::from_le_bytes(data), page_size);
    }

    #[test]
    fn guest_clear_raises_a_held_display_change() {
        use crate::virtio::gpu::protocol::VIRTIO_GPU_EVENT_DISPLAY;
        use crate::virtio::{InterruptHandler, InterruptType};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use vm_memory::GuestAddress;

        #[derive(Default)]
        struct ConfigChanges(AtomicUsize);

        impl InterruptHandler for ConfigChanges {
            fn try_signal(&self, interrupt: InterruptType) -> Result<(), crate::Error> {
                if matches!(interrupt, InterruptType::ConfigChange) {
                    self.0.fetch_add(1, Ordering::SeqCst);
                }
                Ok(())
            }
        }

        let mut gpu = Gpu::new(
            GpuBackendConfig::default(),
            1,
            NoopDisplayBackend,
            #[cfg(target_os = "macos")]
            crossbeam_channel::unbounded().0,
        )
        .unwrap();
        let changes = Arc::new(ConfigChanges::default());
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x1000)]).unwrap();
        gpu.device_state =
            DeviceState::Activated(mem, InterruptTransport::from_handler(changes.clone()));
        let events_read = |gpu: &Gpu<NoopDisplayBackend>| {
            let mut events = [0u8; 4];
            gpu.read_config(0, &mut events);
            u32::from_le_bytes(events)
        };

        // The guest has read the first change when the second arrives.
        gpu.display_events.display_changed();
        gpu.display_events.display_changed();
        assert_eq!(events_read(&gpu), VIRTIO_GPU_EVENT_DISPLAY);

        // Clearing the first raises the second.
        gpu.write_config(4, &VIRTIO_GPU_EVENT_DISPLAY.to_le_bytes());
        assert_eq!(events_read(&gpu), VIRTIO_GPU_EVENT_DISPLAY);
        assert_eq!(changes.0.load(Ordering::SeqCst), 1);

        gpu.write_config(4, &VIRTIO_GPU_EVENT_DISPLAY.to_le_bytes());
        assert_eq!(events_read(&gpu), 0);
        assert_eq!(changes.0.load(Ordering::SeqCst), 1);
    }
}
