//! Shared code for the install tools (`recstrap`, `recchroot`, `recfstab`, `recsetup`).

#[cfg(feature = "contracts")]
pub mod contract;
pub mod error;
pub mod fstab;
pub mod guard;
pub mod output;
pub mod session;

/// The default software set on the release medium: `list` (the group recipes
/// of the variant's `[desktop].recipes`, one name per line, in install order)
/// and `recipes/` (those recipes and their deps). recsetup's software step
/// installs the list into the target through Recipe with `recipes/` as its
/// recipes folder; a medium without it (a test ISO) installs the base alone.
/// `recipes/` also has the release's recipes of [`AB_APP`] and [`MUTABLE_APP`],
/// when the system has a desktop: the step adds the one that fits the install.
/// It is on the live medium's overlay only, never in an installed system.
pub const DEFAULT_SET_DIR: &str = "/usr/lib/recsetup/default-set";

/// The app only an A/B system gets, with the default software set.
pub const AB_APP: &str = "recab-gui";

/// The app only a mutable system gets, with the default software set.
pub const MUTABLE_APP: &str = "updater-gui";

/// Recipe's offline package cache (`sha256/<hex>`), which Recipe reads before
/// the network whenever this directory exists. The release medium no longer
/// carries the files the default set pins: `recupdate fetch-parts` unpacks the
/// release's category parts into this folder (its default is a literal copy of
/// this constant, `DEFAULT_RECIPE_CACHE_DIR` in tools/recupdate/src/parts.rs;
/// keep them equal) and recsetup's software step does so on the target disk.
/// An installed system never has it.
pub const RECIPE_CACHE_DIR: &str = "/usr/share/recipe/cache";

/// Where recsetup's software step keeps the fetched package parts, relative to the
/// target root: the parts' download folder and the unpacked package cache, on the target
/// disk. The step removes the folder when it ends; the install scenario checks that.
pub const FETCHED_PARTS_DIR: &str = "/var/tmp/recipe-parts";
