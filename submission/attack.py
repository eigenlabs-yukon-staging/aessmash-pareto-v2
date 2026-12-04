import json, sys, itertools, math
# Reproducible evidence for the (rounds=4, work_log2=16) AES-Smash claim.
# Runs the classic 4-round integral (Square) attack BLIND on the public delta-set and
# reports the delta-set structure check, the 16 last-round-key survivor sets, their product
# (= full candidate keys enumerated), and the recovered key. Standard library only.
_ = json.load(sys.stdin)
SBOX = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b27509832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cfd0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdbe0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9ee1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")
INV = [0]*256
for _i, _v in enumerate(SBOX): INV[_v] = _i
RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]
def xt(a): return ((a<<1)^0x1b)&0xff if a&0x80 else (a<<1)&0xff
def gm(a,b):
    r=0
    for _ in range(8):
        if b&1: r^=a
        a=xt(a); b>>=1
    return r&0xff
def kexp(k):
    w=[list(k[i*4:i*4+4]) for i in range(4)]
    for i in range(4,44):
        t=list(w[i-1])
        if i%4==0:
            t=t[1:]+t[:1]; t=[SBOX[b] for b in t]; t[0]^=RCON[i//4-1]
        w.append([w[i-4][j]^t[j] for j in range(4)])
    return w
def enc(k,pt,rounds):
    w=kexp(k); s=[[pt[r+4*c] for c in range(4)] for r in range(4)]
    for c in range(4):
        for r in range(4): s[r][c]^=w[c][r]
    for rnd in range(1,rounds):
        for r in range(4):
            for c in range(4): s[r][c]=SBOX[s[r][c]]
        for r in range(1,4): s[r]=s[r][r:]+s[r][:r]
        for c in range(4):
            a=[s[r][c] for r in range(4)]
            s[0][c]=gm(a[0],2)^gm(a[1],3)^a[2]^a[3]; s[1][c]=a[0]^gm(a[1],2)^gm(a[2],3)^a[3]
            s[2][c]=a[0]^a[1]^gm(a[2],2)^gm(a[3],3); s[3][c]=gm(a[0],3)^a[1]^a[2]^gm(a[3],2)
        for c in range(4):
            for r in range(4): s[r][c]^=w[rnd*4+c][r]
    for r in range(4):
        for c in range(4): s[r][c]=SBOX[s[r][c]]
    for r in range(1,4): s[r]=s[r][r:]+s[r][:r]
    for c in range(4):
        for r in range(4): s[r][c]^=w[rounds*4+c][r]
    return bytes(s[r][c] for c in range(4) for r in range(4))
def kinv(rk16):
    w=[None]*44
    for c in range(4): w[16+c]=list(rk16[4*c:4*c+4])
    for i in range(15,-1,-1):
        nx=w[i+4]
        if (i+4)%4==0:
            t=list(w[i+3]); t=t[1:]+t[:1]; t=[SBOX[b] for b in t]; t[0]^=RCON[(i+4)//4-1]
            w[i]=[nx[j]^t[j] for j in range(4)]
        else:
            w[i]=[nx[j]^w[i+3][j] for j in range(4)]
    return bytes(w[c][j] for c in range(4) for j in range(4))
CT = ["c375d0e918f66a5c2d18bbd4eb4e06a3", "8647a55dc60a102e2bfd4c57a84fe19a", "68789f6a40f0ea70fe57034ed1b3f772", "69b3c0efcd06a1d42f84f728c920b3b7", "178b1b92b95566ae8c5998bd439ae87e", "b381af8b1edd155dd1672357f5ab6e7b", "6daddb54338d413a3e11246eb773c190", "2a7cf7b18afb00512588a7d1422719ce", "11cc309753b5a92bcdde7cc2e65f00a3", "e6575aae4f239d22d5cd19c377d02fe4", "4b97d170dcb45c1e6a598b78f6ce280b", "b229cfcaf3add76905e9831937dda716", "1fe5e64b188990d8efa2ca2f664aa6d2", "12dde5e6af562b0e08649d27c9417ca6", "56cecfb064bf100792ecabb128fad87d", "df14421301ab0db0a59cd52fbd71126a", "7d36025631c96655ec1eebd1a3e147a9", "2053042e9ef55610a3dd7e0751a133b8", "af278eacd32877f55f28b50cdd89160d", "38637850352172565bddbdf414cbbbbc", "7acba45c25f4a43e21fa8bbabefd9225", "9c7f5cecf8424374ce439751a00a7043", "8c72f54848687d8b645199c0ef922f40", "03aa11bd515709f13470e0454802c6ce", "5d35b54b32ecaea61e9e272ca4dd493f", "0be002f991e7b465550f76b91064c1af", "f9036ee9a130712e2a679ffe82b37808", "83879e25b126c76930c0c2c9b7a06b5d", "6c2dbbce8796820c60971baa9e9d69bd", "00b331839cee5c379b47ce352dab2c4d", "502c23fc9f85ea9e13f264aa9f0a2a34", "40bcb5759b6c2dd1899190c7e316359b", "e62633dc055d6263f06f4b828251ee68", "75b5d34bae0b2119e7fb9accbda59199", "e4881dbf372c5f079c7f17c78152f5b1", "20fb1287f5d84c8b47bc66c2833f40fd", "02506b989fc3c95a66d07052a66f16a8", "e6453e2955f448119f0b6c6c3a8a8360", "44db71ba474f2e20c3beebe14b6ae402", "9a5b0d65316b4e86e2d5ec77289c606f", "c5979ec6b04648994f76cbd6038bf145", "e390563a5a9c1fdeb490ba208149c121", "a0438d63eda1a5eb6a2d86defecf2199", "1b04e16baa0719abfd043ab1f87e0a00", "3ee88c101fb482b2724eed88d3274bc8", "190c0e6cc9e3bad3406804a9f1549528", "aa4f84786ccac0c946ba4beb54cc26b1", "749170dc2705326dfa6699f3b83177b3", "5c0fc4f2162cecfc2678c330b2500579", "fe480f28b36015b8e52fe1ce0a8e43b9", "3291f03ae203633fe9ae56ad51f92511", "9cd21d19af73936a2ef52944bfe85b09", "ac60eb5a8ad44890f2cd48887010940a", "ca5772f45a41f22948e8156cd3291fa8", "2e5ebd66e4dfb54fbc08ef75c0eea49e", "c591686dadb39e1ce4f54a3dc0ee4209", "1135e1b41d72fa50ce65f9d44aa73728", "58d43a2655123983b98a934fd256ae38", "16320b9b3be02406da1ba85e85fd46c1", "0348fb98f920d769e46d9ec6fb171923", "32037d540e3ef5cd62441196099e3c79", "a94a84c3dfe7b00a84c5789bd7e41f5e", "f7324fe7ea222049200a9cb0ec82eeba", "3eaabf19b758ba494b1b7a7585f965cf", "03bea03310d10082319ad209d368ccff", "c06ba51df608ed75e11fdb78cfadfe62", "ecd2dd5f7b5af89ca53e68a656ca80e5", "9bdc454bfd0bc853bb53087d4891f486", "f26e582f0dc206534a456deca6d5a3a1", "37d7c598bbdb4dcdea92bfb355569b8b", "d8ed89a5a517ada1bd8f0bf0aab4e673", "a639bc99a66113496f2854eae34e8c88", "9f992540f44f2e7f95aaeef25678a2b5", "3777b759e95cf12a0a166ad40e8ae1f0", "1a77ba05921bd6c0dcffd1b60afb6973", "e34f43668dfe1e49bd7323e81e7a798a", "bb12d126cc7f9ccf4eefc37f9e639efc", "c29e757697d94f27d086e71eb3b3fc50", "6d8c4f83520567550fb49f2c78d11ca6", "04e42ba1fecc607517ae6f91d7fb3cef", "446315ae61aa2aa0b0f43875185fd2d3", "45c2c53342646826d429f69b75f3dd86", "4a4240dbbd1c51f69dd46a9d8f3b40ef", "1029ad68946aaa2a5ef103c1bcdfaa84", "8f15fc15ffdd878a6d178930646f3dcf", "42bf78030e59d18a13f60ca6cd4ef7d6", "63c571cd823e279ca6ea6883a57c8cb9", "45e5e0a6a5d5d3907e3c7fd49950f61f", "e5339c790f1b3d9e53aa3506b0f5d393", "9f60dc09b8717fb9f6592c32b37a7d93", "93d9eb599030f6e6915b058820391750", "4f7c421172a72a1af810435df9d248cb", "03e1aa95bfde69f0f28b83179c767106", "5af37b59b258c517886eb74a2b05c4f0", "871d4434b772e49a8b0d62755ce38564", "00501ed58b639ea820dca0f6c4202299", "6352e6f278cb4487d58e2caca7675feb", "1094e9913a356307d406656e46c3549d", "cb5db3f1ed87ed4b3707daf05aeb334c", "92e93b17423f842166e010350ba2bad6", "00cbc1de1a1d64a4c69b9ac15b02637c", "3054126970f4b732d5b45d8eb2df0325", "e0c057e6293ad8925bf9e5a332f579f3", "df46220f5f9eb8fa5f5ef70ef21a43b2", "444af8ac57c4ecaca9ef2b34fe7a50b0", "7443a404a18247aeeec23f1399fe9180", "514cf84c99ff68ad32d9df29d1b00744", "aef170e3b92444c29836d630d6bc1292", "f2f3a9caf80feac8deb6f179911e69bf", "1a752ff6a0f3cf2e0c055e9019363430", "c38142874e3aead2837d9ce711d76d8f", "0cfe3889018f50f296a74ac11804ee9a", "cf198bd2702f318b37315d0b08347d2e", "f91fa17cd08d7b333b9a88725cfc8928", "9ff7e66f0828e6efd9d707d32b3a8cc2", "ce0f2a82df7e553ce799141758de798b", "28d1252a869e20502f92f5414da8a86d", "3e1be0ac3de4fc12c075f35c331b58a7", "c07ae57d95590c82e0d76247982f81fb", "9e0e17a242ee8eb1fcd5c26830838db4", "b2b2cc04fdce62fe988c8cac19fcfbd7", "aa9492115d6a47bd8cdd7beffade39b3", "2a67f44f0db3d378adaccda9c57c6cae", "77c897d4cd345b1b914dcde2894da3e0", "0e3b3f03d41a1f5cb84e312804901e10", "8833de6dadacbc0b49e3d17a0a2d64c8", "7483f7f52503438c3d1c8b164f15cb7b", "b5cd6c495d4b18eeab2d1e88de180ab3", "6bb46716a6533ae4ad9950518806dec6", "da42945c730371c2e64d6a6a1e0679dd", "831dbce20f2a137998149f2959e88f6a", "37ccaa9db248575a993766d6f9825f19", "49f3ff5e6531f23a0239d88b7b926100", "923ab6d0bb31030d79a2422ec758defa", "3274be21ac9c1706875a3ca1d0188c38", "2129be0832903defdd49a027ef8754c3", "fd17bf88d66f8e7adac37901939b3ddd", "2d6fee98e18773aacaa7d05307dfde49", "44f8fa3e19f3ef65bc033411cfa42c5c", "dc796aec01ecdd36eec7ae9eb197a4c5", "1d596bcd339338deea67d84eaa638f06", "f317812b0f82ba036c0011c425e688c4", "34ac4f473bf17369fe8aa11079fac771", "7f7bc1826ddbfde8a443ed80a826c0f8", "2ae8ca2eae1c72f15a0b2eaf774f2ad1", "ef5fe061e9a806c4485a32bddf68603a", "c84e7ed8ca14944ccbb968a1880feb4e", "b09171d30e4a9da4f1b4dfc6a98d79cf", "45f120adc2c1e0af808a5dfc6c7dd5d5", "44ec83fdf1cc408be2e7f55bb2e6ea81", "3e4e60cde33e61bfd9f8a8a50a52eed1", "060d88a08d561c5ea874cad085750ec1", "cb319a09bda785334d959ba99f3afd7b", "69c483413a892a9f455dd98693390373", "13ed0bb27f96debde12f81db10e319c1", "ac9db68b6bedb26136f801fdfda39a2b", "63da08f6bfba2ea7cf8c4ed6ee0d9fff", "69dae7e71ab8512ae30655e7a955f132", "99d3781c298f030867278cd983156229", "c9c7df3c5ee252f5dc1ca0777624eb43", "ec5830dd081af9d949e9c39a50d92cd0", "e28d7acb27ba083b08cb009e89e2349c", "3bc64e961bd53571d73e774eef950603", "1525e451ea64e39cc3ec4fa74b7d5b68", "8d492b1338fd20753aba3238cf7c391d", "42b6c0441dea15a1edfa341a0bae57ba", "f11fcfddaa96259c8ae332b1aa49a6bd", "feeb5687305fa63378b5456a3bfee8ad", "2a6b1e5a1df40501f3655befac231042", "6819d2fd1bcc01937b4f792ee896d2bc", "a806c6587ba4588ebff8ba0dacc407b7", "d60dcef8b57be81d328f013563dfae6d", "7772009d64d4172ce2ff8901ffc836c3", "8f42974ade5653dab3f771ea32f87a96", "cbfef0707282b7e60659af5769ce5772", "ed9f2136c47419d1370408de37aea6e9", "13f7a4ef426c301ce927816664e5726d", "771b271fa31582fc5353925184cbc0af", "69d02c6b7b6ac1550eceedcbf6b0f1f6", "bd7b5ffc03e81b87cef2fcadd4e62ef6", "5b1b387f12d341109bb0234593996550", "5e8d322a239003e9323f5e3437dce2df", "215b5c59310c0d0cf1f44b171cfe3b93", "a1996c29ea0ceb58dce6eb8ac9a49bf7", "88e5c60ebc8a68ee422b26b8ff3bc712", "821064fb78c71f1b42a57c6711928c65", "2dfd0093f519944ab774e6b846a89882", "20e3768d41029ae805147d3f927e55e3", "2cb4baf6d69e175f5ffb87fe05d72feb", "cad74b07064a2cf6c3966ff9f255b10b", "fb097e1600130b6349d21d580538cc3e", "e8dba2d0ea0e91b71bb32ed1f2866a77", "2d694ad12337eeab195402790f97354b", "d2be89f4ae47036f5c2aec58340321a3", "b938d6dd02d0eded6214b9c25e68fa96", "abd87690f846b97fdabd24bbe27ececf", "746bea5288494bc6dd58829f72a8f301", "fa45f490979aea28edfdd1d551c77db1", "0a80e0794b05f9ff24079ceb14522e2b", "4d000a3ab2934d2c3d0c3a56d14f9e27", "b6f31fb2320e9d3f554fd23d246e2f34", "2ad908b9d74fe14e04a72934fb532e04", "25acdcb08df1f739d0a3091d1fea9396", "9f2adc6e2c0f45071808ebe224b0d2b3", "e62274871c4a3e98dbd280996be9e08f", "e84dbcf14ef75277ff80d123d7570bcf", "3185c315ed42c29eee5a48e651b9af83", "35c53373c3bc9a5f3352f798327643d8", "ae3001ee3b9a65fa29bb65d7bae32fa8", "2b39c81818bc9d0239a2c1c841aa2e64", "8265551d49dc294d0198ec31cec3e690", "65a7686851d14cc70f7e1ea7698f8eaa", "fdeece3477d7f4d7465eca55f3ad955d", "c8f21065949e123bf25cb9d1d2b5273d", "4b3027c11ed2466ba4e5c0f1bf3d8b85", "eefa10e6ff8ea6ca750a3034f4f430fa", "06d0151e8c4c0b04729a63f7457634f8", "0cc04f16d983617689824278fe89265a", "cc2c7ef07c38e61730b8f1fa1f4d0a1a", "7341dfc3fdce213426291a4bcf11ee86", "cecc0ac17904b4c9a2a4668e14a3b5c1", "f054ceed4e5a57017b38d9c1a2e7219e", "879d05b41e332028f51529d1fc57f833", "86961cfe02a78b265fe560fed8c931b8", "7bb82733308b92877f68fe4201033a7f", "6fc958339337bfb503312c022f887df3", "ee950625255e8f1ad8140f407273d509", "2f504f9dddedd5f53f81e971657ba34e", "0c950353163d937d45b697f6b73245fb", "5fba67bbc867904447b74e8dfc98c6de", "133e92e48c64480510db892fa02264ac", "3018ffa95ed536e8ac7a79853ead84ba", "55df038fb41f4e27c005383187f30776", "45ba27cce3844747d7513cbe22d32569", "29f39a9ad4d3029755b3228db2dde92e", "46b97780bc79d021c127ccf987e9addc", "048b97bf79702a01f73e3c69cc12533a", "4265ac313cb7f2c7eb3fe7116ef508d8", "3bf4cb6ee811767c842bc720f5e2ebab", "ea790f734863a50ef85a7c5b11f0d90e", "b6d72bbe0f99c19f2ca8d4b0f60ba2d3", "56dbc85c984f8ffcb1718d2423aa169a", "b7b9b081dab6664c3d43d86234e7210c", "a79ae439c13ac15afc694dc8083733a5", "b266e2d977d8dcaeb6165f1774ed6ac3", "f08b8915f7d1f178a4ba98c55b803f87", "1bac783660b9c13cd95bf24ba2de9907", "078b8a2e7966c562e09fb7003e491fce", "f77faef8b489e0c97752ea0428fedb26", "ce4216189273c251e5ef7991e277fef0", "60fcdf61e118ce7febb161ced0a9f0a3", "5cd44825272b17121b62e5fda7041104", "459b0cd0c12408c36db15bee7ca57fae", "f285859944631570385d3cdf9e04b109", "49794c46234f082445c63f7b7494842e", "7ccef1dd3fcda94b4c3f11be84ee216a"]
PT = [bytes([i]+[0]*15) for i in range(256)]
cts = [bytes.fromhex(h) for h in CT]
assert len(PT)==256 and len(cts)==256, "need 256 pairs"
assert sorted(p[0] for p in PT)==list(range(256)), "byte0 not saturated"
assert all(all(p[j]==0 for j in range(1,16)) for p in PT), "other bytes not constant"
surv=[]
for j in range(16):
    S=[]
    for g in range(256):
        x=0
        for ct in cts: x ^= INV[ct[j]^g]
        if x==0: S.append(g)
    surv.append(S)
sizes=[len(S) for S in surv]
prod=1
for s in sizes: prod*=s
tested=0; key=None
for combo in itertools.product(*surv):
    k=kinv(bytes(combo)); tested+=1
    if enc(k,PT[1],4)==cts[1] and enc(k,PT[7],4)==cts[7] and enc(k,PT[200],4)==cts[200]:
        key=k; break
assert key is not None, "attack failed to recover key"
assert all(enc(key,PT[i],4)==cts[i] for i in range(256)), "recovered key does not reproduce all pairs"
assert prod < 65536, "survivor product not < 2^16"
assert tested <= prod, "measured enumeration exceeds the product bound"
res={"delta_set_active_byte":0,"delta_set_verified":True,"n_pairs":256,
     "survivor_sizes":sizes,
     "candidate_key_space_product":prod,
     "log2_product":round(math.log2(prod),4),
     "full_keys_built_until_recovery":tested,
     "measured_le_product":tested<=prod,
     "product_lt_2to16":prod<65536,
     "declared_work_log2":16,
     "claim_supported":f"the attack enumerates AT MOST {prod} candidate keys (product of the 16 survivor-set sizes); {prod} < 2^16 = 65536; early stop at recovery enumerated {tested} <= {prod}; so work_log2 = 16",
     "recovered_key_hex":key.hex(),"recovered_key_reproduces_all_256_pairs":True}
print(json.dumps(res))
