#pragma once

namespace nt::process::pdb
{
	// Resolves unset process_offsets.hpp entries from the running ntoskrnl.exe
	// CodeView record and the matching public PDB. Never overwrites manual values.
	// Prints one line and leaves the unresolved fields unset on failure.
	void resolve() noexcept;
}
