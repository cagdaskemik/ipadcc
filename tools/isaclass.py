"""Class of a post-ARMv8.0 instruction, from its llvm-mc mnemonic and operands. None means plain ARMv8.0."""
import re

LSE = re.compile(r'^(cas|casp|ld(add|clr|eor|set|smax|smin|umax|umin)|st(add|clr|eor|set|smax|smin|umax|umin)|swp)(a|l|al)?(b|h)?$')


def cls(m, ops):
    if LSE.match(m): return 'LSE_atomic'
    if re.match(r'^ldapr(b|h)?$', m): return 'RCPC_ldapr'
    if re.match(r'^(ldapur|stlur)', m): return 'RCPC2_ldapur_stlur'
    if m in ('xpaci','xpacd'): return 'PAC_xpac'
    if re.match(r'^(pac|aut)(i|d)(a|b|za|zb)$', m) or m=='pacga': return 'PAC_sign_auth_reg'
    if m in ('retaa','retab','braa','brab','blraa','blrab','braaz','brabz','blraaz','blrabz','eretaa','eretab'): return 'PAC_branch'
    if m in ('ldraa','ldrab'): return 'PAC_ldraa'
    if m=='fjcvtzs': return 'JSCVT_fjcvtzs'
    if m.startswith('crc32'): return 'CRC32'
    if m.startswith('sha512') or m in ('eor3','bcax','rax1','xar') or m.startswith('sm3') or m.startswith('sm4'): return 'SHA3_SHA512_SM'
    if m in ('sdot','udot','usdot','sudot'): return 'DOTPROD'
    if re.match(r'^frint(32|64)(x|z)$', m): return 'FRINTTS_v85'
    if m in ('fcmla','fcadd'): return 'FCMA_v83'
    if m in ('sqrdmlah','sqrdmlsh'): return 'RDM_v81'
    if m in ('cfinv','rmif','setf8','setf16','axflag','xaflag'): return 'FLAGM'
    if m in ('sb','ssbb','pssbb') : return 'SB_SSBS'
    if m.startswith('bf') and m not in ('bfi','bfm','bfxil','bfc'): return 'BF16'
    if m.startswith('f') and (re.match(r'^h\d', ops) or re.search(r'\.(4|8)h\b', ops)) and not m.startswith('fcvt') and m!='fmov':
        return 'FP16_arith'
    if m=='fmov' and re.match(r'^h\d+, #', ops): return 'FP16_arith'
    return None
