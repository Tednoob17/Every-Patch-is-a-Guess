/// find-unpaired-active.cocci
/// Find nft_is_active() calls in functions that do NOT have
/// nft_is_active_next(). CVE-2024-1085 pattern.
///
/// Usage:
///   spatch --sp-file find-unpaired-active.cocci --dir path/to/net/netfilter/

@has_active@
identifier fn;
position p;
@@

fn(...) {
  ...
  nft_is_active@p(...)
  ...
}

@has_next depends on has_active@
identifier has_active.fn;
@@

fn(...) {
  ...
  nft_is_active_next(...)
  ...
}

@script:python depends on has_active && !has_next@
fn << has_active.fn;
p << has_active.p;
@@

coccilib.report.print_report(p[0],
  "nft_is_active() in %s() without nft_is_active_next (CVE-2024-1085 pattern)"
  % fn)
