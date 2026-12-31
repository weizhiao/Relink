//! Device memory and a single AQL dispatch. Relink supplies the descriptor.
use redline_rocr::{
    CompletionSignal, DevicePool, GpuDevice, KernargPool, KernelMetadata, LaunchGeometry, QueueSet,
    Symbols, abi,
    packet::{KernelDispatchPacket, PacketImage},
};
use std::{ffi::c_void, io::Write, ptr, time::Duration};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn check(status: abi::Status) -> Result<()> {
    match status {
        abi::STATUS_SUCCESS => Ok(()),
        _ => Err(format!("ROCr memory operation failed ({status:#x})").into()),
    }
}

// Redline's DevicePool allocates data buffers. Code needs the executable flag.
pub struct Code<'a> {
    symbols: &'a Symbols,
    address: *mut c_void,
    len: usize,
}

impl Drop for Code<'_> {
    fn drop(&mut self) {
        unsafe { (self.symbols.memory_pool_free)(self.address) };
    }
}

impl<'a> Code<'a> {
    pub fn allocate(symbols: &'a Symbols, gpu: &'a GpuDevice, len: usize) -> Result<Self> {
        unsafe extern "C" fn collect(pool: abi::MemoryPool, data: *mut c_void) -> abi::Status {
            unsafe { &mut *data.cast::<Vec<abi::MemoryPool>>() }.push(pool);
            abi::STATUS_SUCCESS
        }

        let mut pools = Vec::<abi::MemoryPool>::new();
        // The callback runs synchronously and the output types match the queried attributes.
        unsafe {
            check((symbols.agent_iterate_memory_pools)(
                gpu.raw_gpu_agent(),
                Some(collect),
                ptr::from_mut(&mut pools).cast(),
            ))?;
            for pool in pools {
                let mut segment = 0u32;
                let mut flags = 0u32;
                let mut allowed = false;
                let info = |key, out| check((symbols.memory_pool_get_info)(pool, key, out));
                info(
                    abi::AMD_MEMORY_POOL_INFO_SEGMENT,
                    ptr::from_mut(&mut segment).cast(),
                )?;
                if segment != abi::AMD_SEGMENT_GLOBAL {
                    continue;
                }
                info(
                    abi::AMD_MEMORY_POOL_INFO_GLOBAL_FLAGS,
                    ptr::from_mut(&mut flags).cast(),
                )?;
                info(
                    abi::AMD_MEMORY_POOL_INFO_RUNTIME_ALLOC_ALLOWED,
                    ptr::from_mut(&mut allowed).cast(),
                )?;
                if !allowed || flags & abi::AMD_MEMORY_POOL_GLOBAL_FLAG_COARSE_GRAINED == 0 {
                    continue;
                }
                let mut address = ptr::null_mut();
                check((symbols.memory_pool_allocate)(
                    pool,
                    len,
                    abi::AMD_MEMORY_POOL_EXECUTABLE_FLAG,
                    &mut address,
                ))?;
                return Ok(Self {
                    symbols,
                    address,
                    len,
                });
            }
        }
        Err("no GPU code pool".into())
    }

    pub fn address(&self) -> *mut c_void {
        self.address
    }

    pub fn upload(&mut self, host: &[u8]) -> Result<()> {
        assert_eq!(host.len(), self.len);
        // No queue has been submitted for this image yet.
        check(unsafe { (self.symbols.memory_copy)(self.address, host.as_ptr().cast(), self.len) })
    }
}

// The descriptor must point to the uploaded gemm kernel until completion.
pub unsafe fn gemm(gpu: &GpuDevice, descriptor: u64) -> Result<()> {
    const M: u32 = 9;
    const N: u32 = 10;
    const K: u32 = 8;
    let a: Vec<f32> = (0..M * K).map(|i| (i % 11) as f32 - 5.0).collect();
    let b: Vec<f32> = (0..K * N).map(|i| (i % 7) as f32 - 3.0).collect();
    let mut c = vec![0.0f32; (M * N) as usize];

    let pool = DevicePool::discover(gpu)?;
    let mut lhs = pool.allocate(size_of_val(a.as_slice()))?;
    let mut rhs = pool.allocate(size_of_val(b.as_slice()))?;
    let output = pool.allocate(size_of_val(c.as_slice()))?;
    // Both inputs are initialized and the queue has not been submitted.
    unsafe {
        lhs.copy_from_host(a.align_to::<u8>().1)?;
        rhs.copy_from_host(b.align_to::<u8>().1)?;
    }

    // Three 64-bit pointers followed by three u32 dimensions, without tail padding.
    let metadata = KernelMetadata {
        kernel_object: descriptor,
        kernarg_segment_size: 36,
        kernarg_segment_alignment: 8,
        group_segment_size: 0,
        private_segment_size: 0,
        dynamic_callstack: false,
    };
    let mut args = KernargPool::discover(gpu)?.allocate_for(metadata)?;
    let mut bytes = args.as_mut_bytes();
    for ptr in [lhs.address(), rhs.address(), output.address()] {
        bytes.write_all(&(ptr as usize).to_ne_bytes())?;
    }
    for dim in [M, N, K] {
        bytes.write_all(&dim.to_ne_bytes())?;
    }

    let done = CompletionSignal::new(gpu)?;
    let mut queues = QueueSet::create(gpu, 1, 128)?;
    let grid = [N.next_multiple_of(8), M.next_multiple_of(8), 1];
    let packet = KernelDispatchPacket::new(
        metadata,
        LaunchGeometry::new(grid, [8, 8, 1])?,
        0,
        args.address(),
        done.raw(),
    )?;
    queues.prepare_batches(&[vec![PacketImage::kernel(&packet)]])?;
    queues.ring_prepared()?;
    if let Err(error) = queues.wait_signal(&done, Duration::from_secs(15)) {
        queues.inactivate_all()?;
        return Err(error.into());
    }
    // The completion signal covers all writes to C. Every f32 bit pattern is valid.
    unsafe { output.copy_to_host(c.align_to_mut::<u8>().1)? };
    println!("C = A ({M} x {K}) * B ({K} x {N})");
    for row in c.chunks_exact(N as usize) {
        println!("{row:?}");
    }
    Ok(())
}
