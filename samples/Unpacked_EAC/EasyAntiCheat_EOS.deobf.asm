; ===========================================================================
; EasyAntiCheat_EOS.sys (v3.2.0, Core.pdb) — Deobfuscated Assembly Listing
; Patched Direct Jumps in Section 7: 10,656 total
;   - mov eax, imm32; add rax, [r12+0x60]; jmp rax -> jmp rel32 : 9,511
;   - add rax, imm32; jmp rax                      -> jmp rel32 : 1,145
; ===========================================================================

; ===========================================================================
; DriverEntry @ 0x000000014026aeb8
; ===========================================================================
  0x14026aeb8:  mov      qword ptr [rsp + 8], rbx              
  0x14026aebd:  push     rdi                                   
  0x14026aebe:  sub      rsp, 0x20                             
  0x14026aec2:  mov      rbx, rdx                              
  0x14026aec5:  mov      rdi, rcx                              
  0x14026aec8:  call     0x14026ae88                            ; __security_init_cookie
  0x14026aecd:  mov      rdx, rbx                              
  0x14026aed0:  mov      rcx, rdi                              
  0x14026aed3:  call     0x1401fd1a9                            ; DriverEntry_CageDispatch
  0x14026aed8:  mov      rbx, qword ptr [rsp + 0x30]           
  0x14026aedd:  add      rsp, 0x20                             
  0x14026aee1:  pop      rdi                                   
  0x14026aee2:  ret                                            

; ===========================================================================
; __security_init_cookie @ 0x000000014026ae88
; ===========================================================================
  0x14026ae88:  mov      rax, qword ptr [rip + 0xa82f9]        
  0x14026ae8f:  test     rax, rax                              
  0x14026ae92:  je       0x14026aeaf                           
  0x14026ae94:  movabs   rcx, 0x2b992ddfa232                   
  0x14026ae9e:  cmp      rax, rcx                              
  0x14026aea1:  je       0x14026aeaf                           
  0x14026aea3:  not      rax                                   
  0x14026aea6:  mov      qword ptr [rip + 0xa82e3], rax        
  0x14026aead:  ret                                            

; ===========================================================================
; DriverEntry_CageDispatch (entry bridge + CFF) @ 0x00000001401fd1a9
; ===========================================================================
  0x1401fd1a9:  jmp      0x140449896                            ; Bridge_DriverEntry
  0x1401fd1ae:  push     rbp                                   
  0x1401fd1af:  sub      rsp, 0x130                            
  0x1401fd1b6:  mov      rdi, qword ptr [r12 + 0x18]            ; [r12+0x18] == vRAX
  0x1401fd1bb:  mov      r11, qword ptr [r12 + 0x190]           ; [r12+0x190] == vRSP_or_HandlerKey
  0x1401fd1c3:  movabs   rcx, 0xa03b59845425f36f               
  0x1401fd1cd:  xor      rcx, r11                              
  0x1401fd1d0:  movabs   r15, 0xc794e1f3d9228341               
  0x1401fd1da:  imul     r15, rdi                              
  0x1401fd1de:  movabs   rax, 0x9778964a968b379a               
  0x1401fd1e8:  sub      rax, rcx                              
  0x1401fd1eb:  mov      rbx, rcx                              
  0x1401fd1ee:  mov      qword ptr [rsp + 0x50], rcx           
  0x1401fd1f3:  add      r15, rax                              
  0x1401fd1f6:  mov      r13, rax                              
  0x1401fd1f9:  movabs   rdx, 0xcdc5976b8d192e2b               
  0x1401fd203:  mov      rsi, rdi                              
  0x1401fd206:  xor      rsi, rdx                              
  0x1401fd209:  imul     rsi, rdx                              
  0x1401fd20d:  mov      rcx, rsi                              
  0x1401fd210:  shr      rcx, 0x3c                             
  0x1401fd214:  mov      rax, rsi                              
  0x1401fd217:  shr      rax, 0x20                             
  0x1401fd21b:  shr      rax, cl                               
  0x1401fd21e:  xor      rax, rsi                              
  0x1401fd221:  movabs   rsi, 0xc9d56d9764ad1295               
  0x1401fd22b:  mov      r9, rdi                               
  0x1401fd22e:  xor      rdi, rsi                              
  0x1401fd231:  imul     rdi, rsi                              
  0x1401fd235:  mov      rcx, rdi                              
  0x1401fd238:  shr      rcx, 0x3c                             
  0x1401fd23c:  mov      r8, rdi                               
  0x1401fd23f:  shr      r8, 0x20                              
  0x1401fd243:  shr      r8, cl                                
  0x1401fd246:  imul     rax, rdx                              
  0x1401fd24a:  xor      r8, rdi                               
  0x1401fd24d:  imul     r8, rsi                               
  0x1401fd251:  xor      r8, rax                               
  0x1401fd254:  movabs   rsi, 0xf73671e9171f8a4a               
  0x1401fd25e:  xor      ecx, ecx                              
  0x1401fd260:  xor      rsi, r8                               
  0x1401fd263:  setne    cl                                    
  0x1401fd266:  mov      qword ptr [rsp + 0x128], rcx          
  0x1401fd26e:  movabs   rdx, 0x892254915c719aab               
  0x1401fd278:  mov      rdi, r9                               

; ===========================================================================
; Bridge_DriverEntry (deobfuscated Section 7 flow) @ 0x0000000140449896
; ===========================================================================
  0x140449896:  lea      rsp, [rsp - 0x1c0]                    
  0x14044989e:  call     0x140379005                            ; save_ctx
  0x1404498a3:  and      rsp, 0xfffffffffffffff0               
  0x1404498a7:  sub      rsp, 8                                
  0x1404498ab:  jmp      0x142242674                           
  0x1404498b0:  jmp      0x142242692                           
  0x1404498b5:  mov      rsp, r12                               ; load ctx frame pointer
  0x1404498b8:  call     0x14037912d                            ; restore_ctx
  0x1404498bd:  lea      rsp, [rsp + 0x1c0]                    
  0x1404498c5:  call     qword ptr [rsp + 8]                   
  0x1404498c9:  lea      rsp, [rsp - 0x1c0]                    
  0x1404498d1:  call     0x140379005                            ; save_ctx
  0x1404498d6:  and      rsp, 0xfffffffffffffff0               
  0x1404498da:  sub      rsp, 8                                
  0x1404498de:  jmp      0x141869030                           
  0x1404498e3:  mov      rsp, r12                               ; load ctx frame pointer
  0x1404498e6:  call     0x14037912d                            ; restore_ctx
  0x1404498eb:  lea      rsp, [rsp + 0x1c0]                    
  0x1404498f3:  call     qword ptr [rsp + 8]                   
  0x1404498f7:  lea      rsp, [rsp - 0x1c0]                    
  0x1404498ff:  call     0x140379005                            ; save_ctx
  0x140449904:  and      rsp, 0xfffffffffffffff0               
  0x140449908:  sub      rsp, 8                                
  0x14044990c:  jmp      0x142072122                           
  0x140449911:  jmp      0x1422426c0                           
  0x140449916:  mov      rsp, r12                               ; load ctx frame pointer
  0x140449919:  call     0x14037912d                            ; restore_ctx
  0x14044991e:  lea      rsp, [rsp + 0x1c0]                    
  0x140449926:  call     qword ptr [rsp + 8]                   
  0x14044992a:  lea      rsp, [rsp - 0x1c0]                    
  0x140449932:  call     0x140379005                            ; save_ctx
  0x140449937:  and      rsp, 0xfffffffffffffff0               
  0x14044993b:  sub      rsp, 8                                
  0x14044993f:  jmp      0x1402030eb                           
  0x140449944:  mov      rsp, r12                               ; load ctx frame pointer
  0x140449947:  call     0x14037912d                            ; restore_ctx
  0x14044994c:  lea      rsp, [rsp + 0x1c0]                    
  0x140449954:  call     qword ptr [rsp + 8]                   
  0x140449958:  lea      rsp, [rsp - 0x1c0]                    
  0x140449960:  call     0x140379005                            ; save_ctx

; ===========================================================================
; save_ctx (serialize GPRs + RFLAGS + XMM0..15 into r12 frame) @ 0x0000000140379005
; ===========================================================================
  0x140379005:  push     rax                                   
  0x140379006:  pushfq                                         
  0x140379007:  pop      rax                                   
  0x140379008:  mov      qword ptr [rsp + 0x10], rax           
  0x14037900d:  pop      rax                                   
  0x14037900e:  movups   xmmword ptr [rsp + 0x10], xmm13       
  0x140379014:  mov      qword ptr [rsp + 0x20], rax           
  0x140379019:  movups   xmmword ptr [rsp + 0x28], xmm1        
  0x14037901e:  mov      qword ptr [rsp + 0x38], r14           
  0x140379023:  movups   xmmword ptr [rsp + 0x40], xmm0        
  0x140379028:  mov      qword ptr [rsp + 0x50], r8            
  0x14037902d:  movups   xmmword ptr [rsp + 0x58], xmm15       
  0x140379033:  call     0x140379110                           
  0x140379038:  mov      qword ptr [rsp + 0x70], r10           
  0x14037903d:  movups   xmmword ptr [rsp + 0x78], xmm7        
  0x140379042:  movups   xmmword ptr [rsp + 0x88], xmm4        
  0x14037904a:  mov      qword ptr [rsp + 0x98], r11           
  0x140379052:  mov      qword ptr [rsp + 0xa0], r13           
  0x14037905a:  mov      qword ptr [rsp + 0xa8], r9            
  0x140379062:  movups   xmmword ptr [rsp + 0xb0], xmm9        
  0x14037906b:  movups   xmmword ptr [rsp + 0xc0], xmm10       
  0x140379074:  movups   xmmword ptr [rsp + 0xd0], xmm8        
  0x14037907d:  movups   xmmword ptr [rsp + 0xe0], xmm6        
  0x140379085:  movups   xmmword ptr [rsp + 0xf0], xmm3        
  0x14037908d:  mov      qword ptr [rsp + 0x100], rsi          
  0x140379095:  movups   xmmword ptr [rsp + 0x108], xmm2       
  0x14037909d:  movups   xmmword ptr [rsp + 0x118], xmm11      
  0x1403790a6:  mov      qword ptr [rsp + 0x128], r12           ; load ctx frame pointer
  0x1403790ae:  mov      qword ptr [rsp + 0x130], rbp          
  0x1403790b6:  movups   xmmword ptr [rsp + 0x138], xmm5       
  0x1403790be:  mov      qword ptr [rsp + 0x148], rdx          
  0x1403790c6:  mov      qword ptr [rsp + 0x150], rdi          
  0x1403790ce:  mov      qword ptr [rsp + 0x158], rbx          
  0x1403790d6:  mov      qword ptr [rsp + 0x160], r15          
  0x1403790de:  mov      qword ptr [rsp + 0x168], rcx          
  0x1403790e6:  movups   xmmword ptr [rsp + 0x170], xmm14      
  0x1403790ef:  movups   xmmword ptr [rsp + 0x180], xmm12      
  0x1403790f8:  push     rax                                   
  0x1403790f9:  lea      rax, [rsp + 0x1d0]                    
  0x140379101:  mov      qword ptr [rsp + 0x198], rax          
  0x140379109:  pop      rax                                   
  0x14037910a:  lea      r12, [rsp + 8]                        
  0x14037910f:  ret                                            

; ===========================================================================
; restore_ctx (restore GPRs + XMM0..15 from r12 frame) @ 0x000000014037912d
; ===========================================================================
  0x14037912d:  movups   xmm13, xmmword ptr [rsp + 0x10]       
  0x140379133:  mov      rax, qword ptr [rsp + 0x20]           
  0x140379138:  movups   xmm1, xmmword ptr [rsp + 0x28]        
  0x14037913d:  mov      r14, qword ptr [rsp + 0x38]           
  0x140379142:  movups   xmm0, xmmword ptr [rsp + 0x40]        
  0x140379147:  mov      r8, qword ptr [rsp + 0x50]            
  0x14037914c:  movups   xmm15, xmmword ptr [rsp + 0x58]       
  0x140379152:  mov      r10, qword ptr [rsp + 0x70]           
  0x140379157:  movups   xmm7, xmmword ptr [rsp + 0x78]        
  0x14037915c:  movups   xmm4, xmmword ptr [rsp + 0x88]        
  0x140379164:  mov      r11, qword ptr [rsp + 0x98]           
  0x14037916c:  mov      r13, qword ptr [rsp + 0xa0]           
  0x140379174:  mov      r9, qword ptr [rsp + 0xa8]            
  0x14037917c:  movups   xmm9, xmmword ptr [rsp + 0xb0]        
  0x140379185:  movups   xmm10, xmmword ptr [rsp + 0xc0]       
  0x14037918e:  movups   xmm8, xmmword ptr [rsp + 0xd0]        
  0x140379197:  movups   xmm6, xmmword ptr [rsp + 0xe0]        
  0x14037919f:  movups   xmm3, xmmword ptr [rsp + 0xf0]        
  0x1403791a7:  mov      rsi, qword ptr [rsp + 0x100]          
  0x1403791af:  movups   xmm2, xmmword ptr [rsp + 0x108]       
  0x1403791b7:  movups   xmm11, xmmword ptr [rsp + 0x118]      
  0x1403791c0:  mov      r12, qword ptr [rsp + 0x128]          
  0x1403791c8:  mov      rbp, qword ptr [rsp + 0x130]          
  0x1403791d0:  movups   xmm5, xmmword ptr [rsp + 0x138]       
  0x1403791d8:  mov      rdx, qword ptr [rsp + 0x148]          
  0x1403791e0:  mov      rdi, qword ptr [rsp + 0x150]          
  0x1403791e8:  mov      rbx, qword ptr [rsp + 0x158]          
  0x1403791f0:  mov      r15, qword ptr [rsp + 0x160]          
  0x1403791f8:  mov      rcx, qword ptr [rsp + 0x168]          
  0x140379200:  movups   xmm14, xmmword ptr [rsp + 0x170]      
  0x140379209:  movups   xmm12, xmmword ptr [rsp + 0x180]      
  0x140379212:  ret                                            

; ===========================================================================
; ResolveKernelApi_SplitMix64 (dynamic import resolver) @ 0x00000001401bf566
; ===========================================================================
  0x1401bf566:  push     r14                                   
  0x1401bf568:  push     rsi                                   
  0x1401bf569:  push     rdi                                   
  0x1401bf56a:  push     rbx                                   
  0x1401bf56b:  sub      rsp, 0x28                             
  0x1401bf56f:  mov      rax, r8                               
  0x1401bf572:  mov      rdi, rdx                              
  0x1401bf575:  mov      rbx, rcx                              
  0x1401bf578:  movabs   rdx, 0xbf58476d1ce4e5b9               
  0x1401bf582:  mov      r8, rcx                               
  0x1401bf585:  imul     r8, rdx                               
  0x1401bf589:  mov      rsi, r8                               
  0x1401bf58c:  shr      rsi, 0x20                             
  0x1401bf590:  mov      rcx, r8                               
  0x1401bf593:  shr      rcx, 0x3c                             
  0x1401bf597:  shr      rsi, cl                               
  0x1401bf59a:  xor      rsi, r8                               
  0x1401bf59d:  imul     rsi, rdx                              
  0x1401bf5a1:  xor      rsi, rbx                              
  0x1401bf5a4:  movabs   rcx, 0x5255f779bb78f466               
  0x1401bf5ae:  imul     rcx, rsi                              
  0x1401bf5b2:  mov      rdx, qword ptr [rip + 0x148a27]       
  0x1401bf5b9:  neg      rcx                                   
  0x1401bf5bc:  mov      r8, qword ptr [rdx + rcx]             
  0x1401bf5c0:  movabs   rcx, 0xa178b1b0cd3bd38a               
  0x1401bf5ca:  imul     rcx, rsi                              
  0x1401bf5ce:  movabs   r9, 0xffbd8d69e4eee1ad                
  0x1401bf5d8:  xor      r9, rbx                               
  0x1401bf5db:  xor      r9, rcx                               
  0x1401bf5de:  mov      edx, eax                              
  0x1401bf5e0:  and      edx, 0x3fffffff                       
  0x1401bf5e6:  shr      rax, 0x1e                             
  0x1401bf5ea:  movabs   rcx, 0x430d82c9aca71622               
  0x1401bf5f4:  imul     rcx, rsi                              
  0x1401bf5f8:  mov      r10, qword ptr [rip + 0x144c99]       
  0x1401bf5ff:  sub      r10, rcx                              
  0x1401bf602:  mov      rcx, rax                              
  0x1401bf605:  call     r10                                   
  0x1401bf608:  mov      r14d, eax                             
  0x1401bf60b:  movabs   rax, 0xf153e29171c49f9                
  0x1401bf615:  imul     rax, rsi                              
  0x1401bf619:  movabs   rcx, 0x67cfaf4f4ed885b4               
  0x1401bf623:  xor      rcx, rbx                              
  0x1401bf626:  xor      rcx, rax                              
  0x1401bf629:  movabs   rax, 0x32cab0ab159a7f21               
  0x1401bf633:  imul     rax, rsi                              
  0x1401bf637:  mov      r8, qword ptr [rip + 0x144c62]        
  0x1401bf63e:  sub      r8, rax                               
  0x1401bf641:  mov      rdx, rdi                              
  0x1401bf644:  call     r8                                    
  0x1401bf647:  shl      sil, 5                                
  0x1401bf64b:  neg      sil                                   
  0x1401bf64e:  xor      sil, 0xa0                             
  0x1401bf652:  mov      ecx, esi                              
  0x1401bf654:  shl      rax, cl                               
  0x1401bf657:  or       rax, r14                              
  0x1401bf65a:  add      rsp, 0x28                             
  0x1401bf65e:  pop      rbx                                   
  0x1401bf65f:  pop      rdi                                   
  0x1401bf660:  pop      rsi                                   
  0x1401bf661:  pop      r14                                   
  0x1401bf663:  ret                                            

; ===========================================================================
; InitDataTables_1 (.data resolver table init) @ 0x00000001400c54e0
; ===========================================================================
  0x1400c54e0:  push     rsi                                   
  0x1400c54e1:  push     rdi                                   
  0x1400c54e2:  sub      rsp, 0x28                             
  0x1400c54e6:  lea      rsi, [rip + 0x2529ab]                 
  0x1400c54ed:  xor      edi, edi                              
  0x1400c54ef:  mov      r8d, 0x180                            
  0x1400c54f5:  mov      rcx, rsi                              
  0x1400c54f8:  xor      edx, edx                              
  0x1400c54fa:  call     0x14026ac80                           
  0x1400c54ff:  movabs   rax, 0x129e23a9cdf4af60               
  0x1400c5509:  mov      qword ptr [rip + 0x252990], rax       
  0x1400c5510:  movabs   rax, 0x3a741925d908a70                
  0x1400c551a:  mov      qword ptr [rip + 0x25299f], rax       
  0x1400c5521:  movabs   rax, 0x5d4ca8c66253319                
  0x1400c552b:  mov      qword ptr [rip + 0x252996], rax       
  0x1400c5532:  movabs   rax, 0xf2fc81e286718a26               
  0x1400c553c:  mov      qword ptr [rip + 0x25298d], rax       
  0x1400c5543:  movaps   xmm0, xmmword ptr [rip + 0x203326]    
  0x1400c554a:  movups   xmmword ptr [rsi + rdi*8 + 0x78], xmm0
  0x1400c554f:  add      rdi, 2                                
  0x1400c5553:  cmp      rdi, 0x20                             
  0x1400c5557:  jne      0x1400c554a                           
  0x1400c5559:  add      rsp, 0x28                             
  0x1400c555d:  pop      rdi                                   
  0x1400c555e:  pop      rsi                                   
  0x1400c555f:  ret                                            
  0x1400c5560:  push     rcx                                   
  0x1400c5561:  lea      rcx, [rip]                            
  0x1400c5568:  add      rcx, 0x2ac559                         
  0x1400c556f:  mov      qword ptr [rsp + 0x10], rcx           
  0x1400c5574:  pop      rcx                                   
  0x1400c5575:  jmp      0x1400c5576                           
  0x1400c5577:  and      al, 8                                 
  0x1400c557a:  out      dx, eax                               
  0x1400c557b:  pop      rax                                   
  0x1400c557c:  xorps    xmm6, xmm6                            
  0x1400c557f:  lea      rdi, [r14 + 0x138]                    
  0x1400c5586:  push     rax                                   
  0x1400c5587:  movabs   rax, 0xffffffffffb02fb3               
  0x1400c5591:  xor      ebx, ebx                              
  0x1400c5593:  jmp      0x14037280e                           

; ===========================================================================
; SelfIntegrityHashLoop_Start (.text SHA/MBA integrity check) @ 0x000000014092c398
; ===========================================================================
  0x14092c398:  push     rbp                                   
  0x14092c399:  mov      rbp, rsp                              
  0x14092c39c:  sub      rsp, 0x1c0                            
  0x14092c3a3:  mov      rax, qword ptr [r12 + 0x18]            ; [r12+0x18] == vRAX
  0x14092c3a8:  mov      qword ptr [rbp - 0xc0], rax           
  0x14092c3af:  mov      rdx, qword ptr [r12 + 0x48]           
  0x14092c3b4:  mov      qword ptr [rbp - 0x118], rdx          
  0x14092c3bb:  mov      rax, qword ptr [r12 + 0x60]            ; [r12+0x60] == ImageBase(0x140000000)
  0x14092c3c0:  mov      qword ptr [rbp - 0x168], rax          
  0x14092c3c7:  mov      rax, qword ptr [r12 + 0x68]           
  0x14092c3cc:  mov      qword ptr [rbp - 0xe0], rax           
  0x14092c3d3:  mov      rax, qword ptr [r12 + 0x90]           
  0x14092c3db:  mov      qword ptr [rbp - 0x130], rax          
  0x14092c3e2:  mov      rax, qword ptr [r12 + 0x98]            ; [r12+0x98] == vR11
  0x14092c3ea:  mov      qword ptr [rbp - 0x68], rax           
  0x14092c3ee:  mov      rax, qword ptr [r12 + 0xa0]            ; [r12+0xa0] == vR13
  0x14092c3f6:  mov      qword ptr [rbp - 0xf0], rax           
  0x14092c3fd:  mov      rax, qword ptr [r12 + 0xf8]           
  0x14092c405:  mov      qword ptr [rbp - 0x148], rax          
  0x14092c40c:  mov      rax, qword ptr [r12 + 0x120]          
  0x14092c414:  mov      qword ptr [rbp - 0x170], rax          
  0x14092c41b:  mov      rax, qword ptr [r12 + 0x128]           ; [r12+0x128] == vR12_orig
  0x14092c423:  mov      qword ptr [rbp - 0x150], rax          
  0x14092c42a:  mov      rax, qword ptr [r12 + 0x140]          
  0x14092c432:  mov      qword ptr [rbp - 0x178], rax          
  0x14092c439:  mov      rax, qword ptr [r12 + 0x148]           ; [r12+0x148] == vRDX
  0x14092c441:  mov      qword ptr [rbp - 0xd0], rax           
  0x14092c448:  mov      rax, qword ptr [r12 + 0x150]           ; [r12+0x150] == vRDI
  0x14092c450:  mov      qword ptr [rbp - 0x1b8], rax          
  0x14092c457:  mov      rax, qword ptr [r12 + 0x158]           ; [r12+0x158] == vRBX
  0x14092c45f:  mov      qword ptr [rbp - 0x140], rax          
  0x14092c466:  mov      rax, qword ptr [r12 + 0x160]           ; [r12+0x160] == vR15
  0x14092c46e:  mov      qword ptr [rbp - 0x1c0], rax          
  0x14092c475:  mov      rax, qword ptr [r12 + 0x188]          
  0x14092c47d:  mov      qword ptr [rbp - 0x18], rax           
  0x14092c481:  mov      r15, qword ptr [r12 + 0x190]           ; [r12+0x190] == vRSP_or_HandlerKey
  0x14092c489:  mov      rcx, rsp                              
  0x14092c48c:  mov      qword ptr [rbp - 0x138], rcx          
  0x14092c493:  lea      r11, [rcx - 0x10]                     
  0x14092c497:  mov      rsp, r11                              
  0x14092c49a:  movabs   rsi, 0x69940ca2b642eb23               
  0x14092c4a4:  imul     rsi, rdx                              
  0x14092c4a8:  movabs   rax, 0x966bf35d49bd14dd               
  0x14092c4b2:  imul     rax, rdx                              
  0x14092c4b6:  lea      r9, [rcx + rax]                       
  0x14092c4ba:  add      r9, -0x10                             
  0x14092c4be:  movabs   rax, 0x841f33a372b5dfb8               
  0x14092c4c8:  cmp      r15, rax                              
  0x14092c4cb:  setb     byte ptr [rbp - 0x48]                 
  0x14092c4cf:  movabs   rcx, 0x841f33a372b5dfb7               
  0x14092c4d9:  xor      r8d, r8d                              
  0x14092c4dc:  cmp      r15, rcx                              
  0x14092c4df:  seta     r8b                                   
  0x14092c4e3:  imul     r9, r8                                
  0x14092c4e7:  mov      r14d, 0x7fffffff                      

; ===========================================================================
; All 26 Dynamic Kernel API Call Sites (0x1401bf566 + Per-Site Unmasking)
; ===========================================================================

; --- API Call Site @ 0x14001404d ---
  0x140014031:  lea      ebp, [rdx + 0x80]                     
  0x140014037:  mov      rsi, qword ptr [rbp + 0x28]           
  0x14001403b:  mov      r8, qword ptr [rip + 0x30ecee]        
  0x140014042:  mov      rdx, qword ptr [rip + 0x30ecef]       
  0x140014049:  mov      rcx, qword ptr [rbp + 0x38]           
  0x14001404d:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x140014052:  movabs   rcx, 0x4a2a49c9e91d7097               
  0x14001405c:  imul     rcx, rax                              
  0x140014060:  movabs   rax, 0x87269013c160f58                
  0x14001406a:  xor      rax, rcx                              
  0x14001406d:  mov      rcx, rsi                              
  0x140014070:  call     rax                                   
  0x140014072:  mov      rax, qword ptr [rbp + 0x40]           

; --- API Call Site @ 0x140019dc9 ---
  0x140019dad:  mov      dword ptr [rsp + 0x20], edi           
  0x140019db1:  mov      r8, qword ptr [rip + 0x3028d0]        
  0x140019db8:  mov      rdx, qword ptr [rip + 0x3028d1]       
  0x140019dbf:  movabs   rcx, 0xc763c90932dc2abd               
  0x140019dc9:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x140019dce:  movabs   rcx, 0xea114441f43a497d               
  0x140019dd8:  imul     rcx, rax                              
  0x140019ddc:  movabs   rax, 0x9e21ed49189837ab               
  0x140019de6:  xor      rax, rcx                              
  0x140019de9:  mov      rcx, r14                              
  0x140019dec:  mov      rdx, rbx                              
  0x140019def:  mov      r8, rdi                               
  0x140019df2:  mov      r9, r15                               

; --- API Call Site @ 0x140031186 ---
  0x14003116a:  mov      dword ptr [rsp + 0x28], ebx           
  0x14003116e:  mov      r8, qword ptr [rip + 0x2eb083]        
  0x140031175:  mov      rdx, qword ptr [rip + 0x2eb084]       
  0x14003117c:  movabs   rcx, 0xc763c90932dc2abd               
  0x140031186:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x14003118b:  movabs   rcx, 0xa7b59e926dae7703               
  0x140031195:  imul     rcx, rax                              
  0x140031199:  movabs   rax, 0xf991553a57082bd4               
  0x1400311a3:  xor      rax, rcx                              
  0x1400311a6:  mov      edx, 0xff                             
  0x1400311ab:  mov      rcx, rsi                              
  0x1400311ae:  mov      r8, rdi                               

; --- API Call Site @ 0x140033196 ---
  0x14003317a:  add      byte ptr [rbp + 1], cl                
  0x14003317d:  in       al, dx                                
  0x14003317e:  lea      r14, [rip + 0x2e020b]                 
  0x140033185:  mov      r8, qword ptr [rip + 0x2f036c]        
  0x14003318c:  mov      rdx, qword ptr [rip + 0x2f036d]       
  0x140033193:  mov      rcx, rdi                              
  0x140033196:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x14003319b:  imul     rax, qword ptr [rsp + 0x60]           
  0x1400331a1:  xor      rax, qword ptr [rsp + 0x38]           
  0x1400331a6:  call     rax                                   
  0x1400331a8:  mov      r8, qword ptr [rip + 0x2e9fe9]        
  0x1400331af:  mov      rdx, qword ptr [rip + 0x2e9fea]       
  0x1400331b6:  mov      rcx, rdi                              
  0x1400331b9:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64

; --- API Call Site @ 0x1400331b9 ---
  0x14003319d:  scasd    eax, dword ptr [rdi]                  
  0x14003319e:  and      al, 0x60                              
  0x1400331a1:  xor      rax, qword ptr [rsp + 0x38]           
  0x1400331a6:  call     rax                                   
  0x1400331a8:  mov      r8, qword ptr [rip + 0x2e9fe9]        
  0x1400331af:  mov      rdx, qword ptr [rip + 0x2e9fea]       
  0x1400331b6:  mov      rcx, rdi                              
  0x1400331b9:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x1400331be:  imul     rax, qword ptr [rsp + 0x58]           
  0x1400331c4:  xor      rax, qword ptr [rsp + 0x30]           
  0x1400331c9:  mov      rcx, r14                              
  0x1400331cc:  xor      edx, edx                              
  0x1400331ce:  call     rax                                   
  0x1400331d0:  mov      eax, dword ptr [rsp + 0x24]           
  0x1400331d4:  mov      byte ptr [rsi], al                    
  0x1400331d6:  mov      word ptr [rsi - 8], r15w              
  0x1400331db:  xor      eax, eax                              
  0x1400331dd:  cmp      dword ptr [r14 + 8], 0                
  0x1400331e2:  setne    al                                    

; --- API Call Site @ 0x140033216 ---
  0x1400331fa:  cmp      dword ptr [rsi + 0x10], 0             
  0x1400331fe:  setne    al                                    
  0x140033201:  mov      word ptr [rsi - 2], ax                
  0x140033205:  mov      r8, qword ptr [rip + 0x2e90bc]        
  0x14003320c:  mov      rdx, qword ptr [rip + 0x2e90bd]       
  0x140033213:  mov      rcx, rdi                              
  0x140033216:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x14003321b:  imul     rax, qword ptr [rsp + 0x50]           
  0x140033221:  xor      rax, qword ptr [rsp + 0x28]           
  0x140033226:  mov      rcx, r14                              
  0x140033229:  xor      edx, edx                              
  0x14003322b:  call     rax                                   
  0x14003322d:  mov      r8, qword ptr [rip + 0x2f02f4]        
  0x140033234:  mov      rdx, qword ptr [rip + 0x2f02f5]       
  0x14003323b:  mov      rcx, rdi                              

; --- API Call Site @ 0x14003323e ---
  0x140033222:  xor      eax, dword ptr [rsp + 0x28]           
  0x140033226:  mov      rcx, r14                              
  0x140033229:  xor      edx, edx                              
  0x14003322b:  call     rax                                   
  0x14003322d:  mov      r8, qword ptr [rip + 0x2f02f4]        
  0x140033234:  mov      rdx, qword ptr [rip + 0x2f02f5]       
  0x14003323b:  mov      rcx, rdi                              
  0x14003323e:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x140033243:  imul     rax, qword ptr [rsp + 0x48]           
  0x140033249:  xor      rax, rbp                              
  0x14003324c:  call     rax                                   
  0x14003324e:  add      r15, rbx                              
  0x140033251:  mov      rax, qword ptr [rsp + 0x40]           
  0x140033256:  xor      rax, r15                              
  0x140033259:  add      rsi, r13                              
  0x14003325c:  add      r14, r12                              
  0x14003325f:  movabs   rcx, 0x28c8c89d33a0ca53               

; --- API Call Site @ 0x14005e3ac ---
  0x14005e390:  mov      dword ptr [rsp + 0x28], edi           
  0x14005e394:  mov      r8, qword ptr [rip + 0x2be2ed]        
  0x14005e39b:  mov      rdx, qword ptr [rip + 0x2be2ee]       
  0x14005e3a2:  movabs   rcx, 0xc763c90932dc2abd               
  0x14005e3ac:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x14005e3b1:  movabs   rcx, 0xea114441f43a497d               
  0x14005e3bb:  imul     rcx, rax                              
  0x14005e3bf:  movabs   rax, 0x9e21ed49189837ab               
  0x14005e3c9:  xor      rax, rcx                              
  0x14005e3cc:  mov      rcx, rdi                              
  0x14005e3cf:  mov      rdx, rbx                              
  0x14005e3d2:  mov      r8, r14                               
  0x14005e3d5:  mov      r9, r15                               

; --- API Call Site @ 0x140076d29 ---
  0x140076d0d:  add      byte ptr [rcx], al                    
  0x140076d0f:  jne      0x140076d48                           
  0x140076d11:  mov      r8, qword ptr [rip + 0x2a6380]        
  0x140076d18:  mov      rdx, qword ptr [rip + 0x2a6381]       
  0x140076d1f:  movabs   rcx, 0xc763c90932dc2abd               
  0x140076d29:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x140076d2e:  movabs   rcx, 0xfc3ddbc369cf1423               
  0x140076d38:  imul     rcx, rax                              
  0x140076d3c:  movabs   rax, 0xd897791a0ff3bf4                
  0x140076d46:  jmp      0x140076d71                           
  0x140076d48:  movabs   rax, 0xd1f0a788bb858b93               

; --- API Call Site @ 0x1400bd150 ---
  0x1400bd134:  loope    0x1400bd1a7                           
  0x1400bd136:  insd     dword ptr [rdi], dx                   
  0x1400bd138:  neg      byte ptr [rdi]                        
  0x1400bd13a:  wait                                           
  0x1400bd13b:  std                                            
  0x1400bd13c:  imul     rax, r14                              
  0x1400bd140:  movabs   rcx, 0x183c4f896b41819a               
  0x1400bd14a:  xor      rcx, rbx                              
  0x1400bd14d:  xor      rcx, rax                              
  0x1400bd150:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x1400bd155:  movabs   rcx, 0xb4886aecb2faab69               
  0x1400bd15f:  imul     rcx, r14                              
  0x1400bd163:  movabs   rdx, 0x79f4568d5a82ebfb               
  0x1400bd16d:  xor      rdx, rcx                              
  0x1400bd170:  imul     rdx, rax                              

; --- API Call Site @ 0x1400cd962 ---
  0x1400cd946:  mov      dword ptr [rsp + 0x20], edi           
  0x1400cd94a:  mov      r8, qword ptr [rip + 0x24ed37]        
  0x1400cd951:  mov      rdx, qword ptr [rip + 0x24ed38]       
  0x1400cd958:  movabs   rcx, 0xc763c90932dc2abd               
  0x1400cd962:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x1400cd967:  movabs   rcx, 0xea114441f43a497d               
  0x1400cd971:  imul     rcx, rax                              
  0x1400cd975:  movabs   rax, 0x9e21ed49189837ab               
  0x1400cd97f:  xor      rax, rcx                              
  0x1400cd982:  lea      r8, [rip + 0x23bbf1]                  
  0x1400cd989:  mov      edx, 0x7e0                            

; --- API Call Site @ 0x1400dd3a5 ---
  0x1400dd389:  add      byte ptr [rax], al                    
  0x1400dd38b:  movaps   xmmword ptr [rsp + 0x40], xmm6        
  0x1400dd390:  mov      r8, qword ptr [rip + 0x23fae1]        
  0x1400dd397:  mov      rdx, qword ptr [rip + 0x23fae2]       
  0x1400dd39e:  mov      rcx, qword ptr [rbp + 0xf8]           
  0x1400dd3a5:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x1400dd3aa:  movabs   rcx, 0xf6f4d6c190fc53c5               
  0x1400dd3b4:  imul     rcx, rax                              
  0x1400dd3b8:  movabs   rax, 0x8000d1953822b372               
  0x1400dd3c2:  xor      rax, rcx                              
  0x1400dd3c5:  mov      rcx, qword ptr [rbp + 0xf0]           
  0x1400dd3cc:  call     rax                                   
  0x1400dd3ce:  nop                                            

; --- API Call Site @ 0x1400ddfc8 ---
  0x1400ddfac:  lea      ebp, [rdx + 0x80]                     
  0x1400ddfb2:  mov      rsi, qword ptr [rbp + 0x58]           
  0x1400ddfb6:  mov      r8, qword ptr [rip + 0x285ca3]        
  0x1400ddfbd:  mov      rdx, qword ptr [rip + 0x285ca4]       
  0x1400ddfc4:  mov      rcx, qword ptr [rbp + 0x68]           
  0x1400ddfc8:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x1400ddfcd:  movabs   rcx, 0xe6608d21c04a1c05               
  0x1400ddfd7:  imul     rcx, rax                              
  0x1400ddfdb:  movabs   rax, 0x3007a1adbdf550b3               
  0x1400ddfe5:  xor      rax, rcx                              
  0x1400ddfe8:  mov      rcx, rsi                              
  0x1400ddfeb:  call     rax                                   
  0x1400ddfed:  nop                                            
  0x1400ddfee:  add      rsp, 0x48                             
  0x1400ddff2:  pop      rbx                                   
  0x1400ddff3:  pop      rdi                                   

; --- API Call Site @ 0x14011d938 ---
  0x14011d91c:  add      r15, -0x20                            
  0x14011d920:  mov      r8, qword ptr [rip + 0x1ff061]        
  0x14011d927:  mov      rdx, qword ptr [rip + 0x1ff062]       
  0x14011d92e:  movabs   rcx, 0xc763c90932dc2abd               
  0x14011d938:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x14011d93d:  movabs   rcx, 0x442c4fdff0ef78f5               
  0x14011d947:  imul     rcx, rax                              
  0x14011d94b:  movabs   rax, 0x5d9da1c0ac47323                
  0x14011d955:  xor      rax, rcx                              
  0x14011d958:  lea      rdx, [rip - 0x11966f]                 
  0x14011d95f:  xor      ecx, ecx                              
  0x14011d961:  cmp      rax, rdx                              

; --- API Call Site @ 0x14011d994 ---
  0x14011d978:  adc      dword ptr [rax], eax                  
  0x14011d97a:  jmp      0x14011d9c0                           
  0x14011d97c:  mov      r8, qword ptr [rip + 0x1ff005]        
  0x14011d983:  mov      rdx, qword ptr [rip + 0x1ff006]       
  0x14011d98a:  movabs   rcx, 0xc763c90932dc2abd               
  0x14011d994:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x14011d999:  movabs   rcx, 0x442c4fdff0ef78f5               
  0x14011d9a3:  imul     rcx, rax                              
  0x14011d9a7:  movabs   rax, 0x5d9da1c0ac47323                
  0x14011d9b1:  xor      rax, rcx                              
  0x14011d9b4:  lea      rcx, [rsp + 0x50]                     
  0x14011d9b9:  lea      rdx, [rsp + 0x58]                     
  0x14011d9be:  call     rax                                   

; --- API Call Site @ 0x140155d10 ---
  0x140155cf4:  add      byte ptr [rcx - 0x41], cl             
  0x140155cf7:  mov      ebp, 0x932dc2a                        
  0x140155cfc:  leave                                          

; --- API Call Site @ 0x140155d47 ---
  0x140155d2b:  mov      r15d, 0xffc83148                      
  0x140155d31:  sar      byte ptr [rcx + rax], 1               
  0x140155d34:  jne      0x140155d87                           
  0x140155d36:  mov      r8, qword ptr [rip + 0x1cd883]        
  0x140155d3d:  mov      rdx, qword ptr [rip + 0x1cd884]       
  0x140155d44:  mov      rcx, r15                              
  0x140155d47:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x140155d4c:  movabs   rcx, 0x51a41dc19c9e50b9               
  0x140155d56:  imul     rcx, rax                              
  0x140155d5a:  movabs   rax, 0x6f3f0fb3550fb5f7               
  0x140155d64:  xor      rax, rcx                              
  0x140155d67:  call     rax                                   
  0x140155d69:  movabs   rdx, 0xf64c715970587d8a               

; --- API Call Site @ 0x1401dde0e ---
  0x1401dddf2:  mov      dword ptr [rsp + 0x28], ebx           
  0x1401dddf6:  mov      r8, qword ptr [rip + 0x13e88b]        
  0x1401dddfd:  mov      rdx, qword ptr [rip + 0x13e88c]       
  0x1401dde04:  movabs   rcx, 0xc763c90932dc2abd               
  0x1401dde0e:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x1401dde13:  movabs   rcx, 0xea114441f43a497d               
  0x1401dde1d:  imul     rcx, rax                              
  0x1401dde21:  movabs   rax, 0x9e21ed49189837ab               
  0x1401dde2b:  xor      rax, rcx                              
  0x1401dde2e:  mov      edx, 0x7f                             
  0x1401dde33:  mov      rcx, rsi                              
  0x1401dde36:  mov      r8, rdi                               

; --- API Call Site @ 0x1401ff264 ---
  0x1401ff248:  sub      dword ptr [rsp + 0x30], esi           
  0x1401ff24c:  mov      r8, qword ptr [rip + 0x123b5d]        
  0x1401ff253:  mov      rdx, qword ptr [rip + 0x123b5e]       
  0x1401ff25a:  movabs   rcx, 0xc763c90932dc2abd               
  0x1401ff264:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x1401ff269:  movabs   rcx, 0x8b7d9ce133d43e8b               
  0x1401ff273:  imul     rax, rcx                              
  0x1401ff277:  movabs   rcx, 0x866454a4bea0b95c               
  0x1401ff281:  xor      rax, rcx                              
  0x1401ff284:  lea      rcx, [rbp + 0x150]                    
  0x1401ff28b:  call     rax                                   
  0x1401ff28d:  nop                                            

; --- API Call Site @ 0x1401ff2dd ---
  0x1401ff2c1:  sub      dword ptr [rsp + 0x30], esi           
  0x1401ff2c5:  mov      r8, qword ptr [rip + 0x123ae4]        
  0x1401ff2cc:  mov      rdx, qword ptr [rip + 0x123ae5]       
  0x1401ff2d3:  movabs   rcx, 0xc763c90932dc2abd               
  0x1401ff2dd:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x1401ff2e2:  movabs   rcx, 0x8b7d9ce133d43e8b               
  0x1401ff2ec:  imul     rax, rcx                              
  0x1401ff2f0:  movabs   rcx, 0x866454a4bea0b95c               
  0x1401ff2fa:  xor      rax, rcx                              
  0x1401ff2fd:  lea      rcx, [rbp + 0x150]                    
  0x1401ff304:  call     rax                                   
  0x1401ff306:  nop                                            

; --- API Call Site @ 0x1401ff356 ---
  0x1401ff33a:  sub      dword ptr [rsp + 0x30], esi           
  0x1401ff33e:  mov      r8, qword ptr [rip + 0x123a6b]        
  0x1401ff345:  mov      rdx, qword ptr [rip + 0x123a6c]       
  0x1401ff34c:  movabs   rcx, 0xc763c90932dc2abd               
  0x1401ff356:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x1401ff35b:  movabs   rcx, 0x8b7d9ce133d43e8b               
  0x1401ff365:  imul     rax, rcx                              
  0x1401ff369:  movabs   rcx, 0x866454a4bea0b95c               
  0x1401ff373:  xor      rax, rcx                              
  0x1401ff376:  lea      rcx, [rbp + 0x150]                    
  0x1401ff37d:  call     rax                                   
  0x1401ff37f:  nop                                            

; --- API Call Site @ 0x1401ff4e4 ---
  0x1401ff4c8:  xor      byte ptr [rbx + rcx*4 + 5], cl        
  0x1401ff4cc:  sar      byte ptr [rip - 0x74b7ffee], 1        
  0x1401ff4d2:  adc      eax, 0x123dd1                         
  0x1401ff4d7:  movabs   rsi, 0xc763c90932dc2abd               
  0x1401ff4e1:  mov      rcx, rsi                              
  0x1401ff4e4:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x1401ff4e9:  movabs   rbx, 0xdcaa4e747f61c0db               
  0x1401ff4f3:  imul     rax, rbx                              
  0x1401ff4f7:  movabs   rdi, 0x7db9d5e3a68f3b2c               
  0x1401ff501:  xor      rax, rdi                              
  0x1401ff504:  mov      rcx, qword ptr [rbp + 0x148]          
  0x1401ff50b:  call     rax                                   

; --- API Call Site @ 0x1401ff51e ---
  0x1401ff502:  xor      eax, edi                              
  0x1401ff504:  mov      rcx, qword ptr [rbp + 0x148]          
  0x1401ff50b:  call     rax                                   
  0x1401ff50d:  mov      r8, qword ptr [rip + 0x123d8c]        
  0x1401ff514:  mov      rdx, qword ptr [rip + 0x123d8d]       
  0x1401ff51b:  mov      rcx, rsi                              
  0x1401ff51e:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x1401ff523:  imul     rax, rbx                              
  0x1401ff527:  xor      rax, rdi                              
  0x1401ff52a:  mov      rcx, qword ptr [rbp + 0x198]          
  0x1401ff531:  call     rax                                   
  0x1401ff533:  nop                                            
  0x1401ff534:  movaps   xmm6, xmmword ptr [rsp + 0x30]        
  0x1401ff539:  add      rsp, 0x48                             
  0x1401ff53d:  pop      rbx                                   
  0x1401ff53e:  pop      rdi                                   
  0x1401ff53f:  pop      rsi                                   
  0x1401ff540:  pop      r12                                   
  0x1401ff542:  pop      r13                                   
  0x1401ff544:  pop      r14                                   
  0x1401ff546:  pop      r15                                   
  0x1401ff548:  pop      rbp                                   
  0x1401ff549:  ret                                            

; --- API Call Site @ 0x1401ff586 ---
  0x1401ff56a:  xor      byte ptr [rbx + rcx*4 + 5], cl        

; --- API Call Site @ 0x1401ff5c5 ---
  0x1401ff5a9:  add      byte ptr [rax], al                    
  0x1401ff5ab:  mov      rcx, qword ptr [rbp + 0x110]          
  0x1401ff5b2:  call     rax                                   
  0x1401ff5b4:  mov      r8, qword ptr [rip + 0x123795]        
  0x1401ff5bb:  mov      rdx, qword ptr [rip + 0x123796]       
  0x1401ff5c2:  mov      rcx, rsi                              
  0x1401ff5c5:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x1401ff5ca:  movabs   rcx, 0xda163270d661efa9               
  0x1401ff5d4:  imul     rax, rcx                              
  0x1401ff5d8:  movabs   rcx, 0xac8d86ddbcff24e6               
  0x1401ff5e2:  xor      rax, rcx                              
  0x1401ff5e5:  mov      rcx, qword ptr [rbp + 0xe0]           

; --- API Call Site @ 0x1401ff645 ---
  0x1401ff629:  sub      dword ptr [rsp + 0x30], esi           
  0x1401ff62d:  mov      r8, qword ptr [rip + 0x12377c]        
  0x1401ff634:  mov      rdx, qword ptr [rip + 0x12377d]       
  0x1401ff63b:  movabs   rcx, 0xc763c90932dc2abd               
  0x1401ff645:  call     0x1401bf566                            ; ResolveKernelApi_SplitMix64
  0x1401ff64a:  movabs   rcx, 0x8b7d9ce133d43e8b               
  0x1401ff654:  imul     rax, rcx                              
  0x1401ff658:  movabs   rcx, 0x866454a4bea0b95c               
  0x1401ff662:  xor      rax, rcx                              
  0x1401ff665:  lea      rcx, [rbp + 0x150]                    
  0x1401ff66c:  call     rax                                   
  0x1401ff66e:  nop                                            
