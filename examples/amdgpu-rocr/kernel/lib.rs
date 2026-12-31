#![no_std]
#![feature(abi_gpu_kernel, stdarch_amdgpu)]

use core::arch::amdgpu::{workgroup_id_x, workgroup_id_y, workitem_id_x, workitem_id_y};

/// Row-major FP32 matrix multiplication. Each work-item computes one entry of C.
///
/// # Safety
/// Launch 8x8 workgroups. A, B and C must cover m*k, k*n and m*n elements
/// respectively, with C writable and disjoint from both inputs. All
/// linear indices must fit in u32.
#[unsafe(no_mangle)]
pub unsafe extern "gpu-kernel" fn gemm(
    a: *const f32,
    b: *const f32,
    c: *mut f32,
    m: u32,
    n: u32,
    k: u32,
) {
    let col = workgroup_id_x() * 8 + workitem_id_x();
    let row = workgroup_id_y() * 8 + workitem_id_y();
    if row >= m || col >= n {
        return;
    }

    let mut sum = 0.0;
    for i in 0..k {
        unsafe {
            sum += *a.add((row * k + i) as usize) * *b.add((i * n + col) as usize);
        }
    }
    unsafe { c.add((row * n + col) as usize).write(sum) };
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
