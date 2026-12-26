#pragma once
#include <cstdint>
#include <string>
#include <string_view>

// HV-assisted usermode manual mapper.
//
// Writes a fully relocated, import-resolved image into a target region through
// cross-cr3 virt_copy (no handle on the target), conceals the image's executable
// pages behind exec/read-split SLAT shadows (instruction fetch sees the image,
// a byte read sees cover bytes), and borrows a target thread to run VirtualAlloc
// and DllMain through a self-disarming trampoline fired off one function pointer.
//
// Address space model, confirmed against the live hypercall set only:
//   - execute view of a shadowed page = our shadow buffer (image code / stub)
//   - read/data view of a shadowed page = the original target page (cover)
// A page is either executable (concealed via shadow, real page left as cover)
// or data (written real so the image can read it). Section alignment must be
// 0x1000 so the split is page-clean.
namespace inject
{
	struct options
	{
		std::uint32_t pid = 0;        // target pid, resolved through hyper-reV
		std::string dll_path;         // DLL on disk to map
		std::string host = "ntdll.dll"; // module that donates cover pages (stub + scratch)
		std::uintptr_t trigger = 0;   // target VA of a function pointer the target calls
		std::uintptr_t at = 0;        // optional pre-allocated RWX target region; 0 => borrow VirtualAlloc
		bool conceal = true;          // split-view hide the image's code pages
	};

	struct result
	{
		bool ok = false;
		std::uint32_t id = 0;
		std::uintptr_t region = 0;    // image base in the target
		std::uintptr_t entry = 0;     // region + AddressOfEntryPoint
		std::uint32_t size = 0;       // size_of_image
	};

	// Maps opt.dll_path into pid. Returns ok=false with a logged reason on any
	// failure; nothing is published to the target that a prior step didn't undo.
	result map(const options& opt) noexcept;

	// Tears down a session's shadows and restores the hijacked pointer.
	bool unmap(std::uint32_t id) noexcept;

	// Prints the live sessions.
	void list() noexcept;
}
