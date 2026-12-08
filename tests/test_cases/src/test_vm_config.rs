use macros::{guest, host};

pub struct TestVmConfig {
    pub(crate) num_cpus: u8,
    pub(crate) ram_mib: u32,
    pub(crate) acpi: bool,
}

#[host]
mod host {
    use super::*;

    use crate::common::{init_config_builder, setup_and_run};
    use crate::{Test, TestSetup};

    impl Test for TestVmConfig {
        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            let mut builder = krun::VmmBuilder::new()
                .vcpus(self.num_cpus)
                .map_err(|e| anyhow::anyhow!("vcpus: {e:?}"))?
                .ram_mib(self.ram_mib)
                .map_err(|e| anyhow::anyhow!("ram_mib: {e:?}"))?;
            if self.acpi {
                builder = builder
                    .acpi(true)
                    .map_err(|e| anyhow::anyhow!("acpi: {e:?}"))?;
            }
            let init_config = init_config_builder(&test_setup, &[]).build();
            setup_and_run(builder, &init_config, &test_setup)
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use std::fs;
    use std::fs::File;
    use std::io::{BufRead, BufReader};
    use std::path::Path;
    use std::str::FromStr;

    fn detect_num_cpus() -> u32 {
        let cpus = fs::read_to_string("/sys/devices/system/cpu/online").unwrap();
        let mut parts = cpus.split("-");
        let low = u32::from_str(parts.next().unwrap().trim()).unwrap();
        if let Some(high) = parts.next() {
            let high = u32::from_str(high.trim()).unwrap();
            high - low + 1
        } else {
            low + 1
        }
    }

    fn detect_ram_size_mib() -> u32 {
        let file = BufReader::new(File::open("/proc/meminfo").unwrap());

        for line in file.lines() {
            let line = line.expect("Could not read line");
            if line.starts_with("MemTotal:") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    let size_kb: u32 = parts[1].trim().parse().unwrap();
                    let size_mib = size_kb / 1024;
                    return size_mib;
                }
            }
        }
        panic!("MemTotal field not found");
    }

    impl Test for TestVmConfig {
        fn in_guest(self: Box<Self>) {
            if self.acpi {
                assert!(
                    Path::new("/sys/firmware/acpi/tables/APIC").exists(),
                    "kernel did not parse the MADT -- ACPI was not used for boot"
                );
                assert!(
                    Path::new("/sys/firmware/acpi/tables/FACP").exists(),
                    "kernel did not parse the FADT"
                );
            }

            assert_eq!(
                detect_num_cpus(),
                self.num_cpus as u32,
                "not all configured vCPUs came online (acpi: {})",
                self.acpi
            );

            let ram_available = detect_ram_size_mib();
            // Check if ram is within 15% of specified
            assert!(self.ram_mib >= (ram_available as f64 * 0.85) as u32);
            assert!(self.ram_mib <= (ram_available as f64 * 1.15) as u32);
            println!("OK");
        }
    }
}
