// Test RANDOM_KMALLOC_CACHES: can different call sites collide?
// Uses kallsyms_lookup_name for internal slab functions.
//
// Build:
//   make -C /lib/modules/$(uname -r)/build M=$(PWD) modules
// Load:
//   insmod test_kmalloc_cache.ko && dmesg | tail -80

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/kallsyms.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Tedsig42");
MODULE_DESCRIPTION("Test RANDOM_KMALLOC_CACHES collision probability");

extern unsigned long random_kmalloc_seed;

static noinline void *site_A(void) { return kmalloc(64, GFP_KERNEL); }
static noinline void *site_B(void) { return kmalloc(64, GFP_KERNEL); }
static noinline void *site_C(void) { return kmalloc(64, GFP_KERNEL); }
static noinline void *site_D(void) { return kmalloc(64, GFP_KERNEL); }
static noinline void *site_E(void) { return kmalloc(64, GFP_KERNEL); }
static noinline void *site_F(void) { return kmalloc(64, GFP_KERNEL); }
static noinline void *site_G(void) { return kmalloc(64, GFP_KERNEL); }
static noinline void *site_H(void) { return kmalloc(64, GFP_KERNEL); }

static void *(*sites[])(void) = {
    site_A, site_B, site_C, site_D,
    site_E, site_F, site_G, site_H,
};
static const char *site_names[] = {
    "site_A", "site_B", "site_C", "site_D",
    "site_E", "site_F", "site_G", "site_H",
};
#define NR_SITES 8

static int __init test_init(void)
{
    void *ptrs[NR_SITES];
    unsigned long addrs[NR_SITES];
    int i, j, collisions = 0;
    unsigned long seed;

    seed = random_kmalloc_seed;
    pr_info("=== RANDOM_KMALLOC_CACHES Collision Test ===\n");
    pr_info("seed=0x%016lx  slots=0..15\n", seed);
    pr_info("\n");

    /* Phase 1: Allocate and compute predicted slot from function address */
    pr_info("--- Predicted slots (hash_64(fn_addr ^ seed, 4)) ---\n");
    for (i = 0; i < NR_SITES; i++) {
        addrs[i] = (unsigned long)sites[i];
        unsigned long slot = hash_64(addrs[i] ^ seed, 4);
        pr_info("  %s: fn=0x%px -> slot %lu\n",
                site_names[i], (void *)addrs[i], slot);
    }

    /* Phase 2: Allocate and detect actual collisions by checking if
     * two allocations from different sites land on the same slab page.
     * Since each random kmalloc cache is a separate kmem_cache with
     * independent slab pages, objects in different caches will never
     * share a slab page. This is detected by virt_to_head_page. */
    pr_info("\n--- Actual cache detection via slab page comparison ---\n");
    for (i = 0; i < NR_SITES; i++)
        ptrs[i] = sites[i]();

    for (i = 0; i < NR_SITES; i++) {
        /* Get the slab page this object belongs to.
         * Different kmem_caches cannot share slab pages, so if two
         * allocations are on the same slab page, they're in the same cache. */
        struct page *p = virt_to_head_page(ptrs[i]);
        pr_info("  %s: obj=0x%px slab_page=0x%px predicted_slot=%lu\n",
                site_names[i], ptrs[i], p,
                hash_64(addrs[i] ^ seed, 4));
    }

    /* Detect collisions: same slab page = same cache */
    for (i = 0; i < NR_SITES; i++) {
        for (j = i + 1; j < NR_SITES; j++) {
            if (virt_to_head_page(ptrs[i]) == virt_to_head_page(ptrs[j])) {
                collisions++;
                pr_info("  >>> COLLISION: %s and %s share a slab page!\n",
                        site_names[i], site_names[j]);
            }
        }
    }

    for (i = 0; i < NR_SITES; i++)
        kfree(ptrs[i]);

    pr_info("\n--- Collision summary ---\n");
    pr_info("  %d collision(s) out of %d pairs\n",
            collisions, NR_SITES * (NR_SITES - 1) / 2);
    if (collisions == 0)
        pr_info("  All sites got unique caches (expected: ~70%% chance of at least 1 collision with 8/16 slots)\n");
    else
        pr_info("  !!! Multiple sites share a cache - flooding possible !!!\n");

    pr_info("\n--- What this means for io_uring ---\n");
    pr_info("  PBUF ring pages are freed via kvmalloc in kbuf.c.\n");
    pr_info("  If any io_uring opcode's call site shares its random slot\n");
    pr_info("  with kbuf.c's slot, flooding that opcode can spray into\n");
    pr_info("  the freed PBUF page's kmem_cache.\n");
    pr_info("  With 16 slots (0-15), birthday paradox says ~70%% chance\n");
    pr_info("  of collision with just 8 sites. In real io_uring with 60+\n");
    pr_info("  opcodes, collisions are essentially guaranteed.\n");

    return 0;
}

static void __exit test_exit(void)
{
    pr_info("test_kmalloc_cache: unloaded\n");
}

module_init(test_init);
module_exit(test_exit);
