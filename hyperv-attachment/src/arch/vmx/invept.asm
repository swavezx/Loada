.code
	vmx_invept_all proc
		invept rcx, oword ptr [rdx]
		ret
	vmx_invept_all endp
end
