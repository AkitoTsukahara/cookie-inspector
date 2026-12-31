# Public Suffix List

Cookie Inspector uses [psl 2.1.284](https://crates.io/crates/psl/2.1.284)
(MIT or Apache-2.0) for offline suffix matching. Its generated data comes from
the [Public Suffix List](https://publicsuffix.org/list/public_suffix_list.dat)
by the Public Suffix List contributors, including private domains.
The list is made available under the [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/).
The [rules used for generation](https://github.com/addr-rs/psl/blob/b17ca4c3ee7cc7c4954f5638f1adbdaf59dcd824/data/rules.txt)
were updated on 2026-12-24 UTC. No list is downloaded during inspection.
