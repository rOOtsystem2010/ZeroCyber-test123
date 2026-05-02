# Huntr Submission Drafts

- **Repository:** `https://github.com/facebookresearch/fairseq`
- **Generated:** `2026-04-22 11:20:01`
- **Candidates (huntr_ready=YES):** **6**

> Notes
> - These are drafts. Verify exploitability and add a PoC before submission.
> - Huntr focuses on real-world external impact; see guidelines: https://huntr.com/guidelines

---
## 1. [CRITICAL] Insecure Deserialization in fairseq/checkpoint_utils.py:340

- **Severity**: `CRITICAL`
- **Type**: `Insecure Deserialization`
- **Location**: `fairseq/checkpoint_utils.py:340`
- **Detected by**: `zerocyber`
- **Evidence score**: `98%`
- **Huntr eligibility**: `likely_osv`
- **CWE**: `CWE-502`

### Summary
torch.load(weights_only=False) can deserialize arbitrary code (RCE risk)

### Vulnerable code
```
torch.load(f, map_location=torch.device('cpu'), weights_only=False)
```

### Evidence excerpt (context with line numbers)
```
     320:     checkpoint on each node.
     321:     """
     322:     local_path = PathManager.get_local_path(path)
     323:     # The locally cached file returned by get_local_path() may be stale for
     324:     # remote files that are periodically updated/overwritten (ex:
     325:     # checkpoint_last.pt) - so we remove the local copy, sync across processes
     326:     # (if needed), and then download a fresh copy.
     327:     if local_path != path and PathManager.path_requires_pathmanager(path):
     328:         try:
     329:             os.remove(local_path)
     330:         except FileNotFoundError:
     331:             # With potentially multiple processes removing the same file, the
     332:             # file being missing is benign (missing_ok isn't available until
     333:             # Python 3.8).
     334:             pass
     335:         if load_on_all_ranks:
     336:             torch.distributed.barrier()
     337:         local_path = PathManager.get_local_path(path)
     338: 
     339:     with open(local_path, "rb") as f:
>>   340:         state = torch.load(f, map_location=torch.device("cpu"), weights_only=False)
     341: 
     342:     if "args" in state and state["args"] is not None and arg_overrides is not None:
     343:         args = state["args"]
     344:         for arg_name, arg_val in arg_overrides.items():
     345:             setattr(args, arg_name, arg_val)
     346: 
     347:     if "cfg" in state and state["cfg"] is not None:
     348: 
     349:         # hack to be able to set Namespace in dict config. this should be removed when we update to newer
     350:         # omegaconf version that supports object flags, or when we migrate all existing models
     351:         from omegaconf import __version__ as oc_version
     352:         from omegaconf import _utils
     353: 
     354:         if oc_version < "2.2":
     355:             old_primitive = _utils.is_primitive_type
     356:             _utils.is_primitive_type = lambda _: True
     357: 
     358:             state["cfg"] = OmegaConf.create(state["cfg"])
     359: 
     360:             _utils.is_primitive_type = old_primitive
```

### Eligibility triggers
- `upload_markers:file`
- `download_markers:download`

### External attack scenario (required for Huntr)
- **Attacker control**: Explain what input the attacker controls (URL, archive, checkpoint file, request parameter, etc.).
- **Reachability**: Show how this code path is reachable in realistic deployments (API endpoint, model download helper, CLI used in a service, etc.).
- **Impact**: Explain the security impact (RCE / arbitrary file write / SSRF to internal network).

### Proof of Concept (PoC)
Provide a minimal PoC that maintainers can run to reproduce.

**Steps:**
1. 
2. 
3. 

### Scanner notes
External-facing markers detected (web/API context). PoC idea: malicious checkpoint file causing code execution at load time; prove attacker can supply the file.

### Suggested fix
- Add validation/sanitization and reject untrusted inputs.
- If applicable, enforce `torch.load(..., weights_only=True)` and avoid loading attacker-supplied checkpoints.

---
## 2. [CRITICAL] Potential Code Injection in fairseq/data/codedataset.py:160

- **Severity**: `CRITICAL`
- **Type**: `Potential Code Injection`
- **Location**: `fairseq/data/codedataset.py:160`
- **Detected by**: `rule_fallback`
- **Evidence score**: `87%`
- **Huntr eligibility**: `likely_osv`

### Summary
Rule-based match for Potential Code Injection. Verify dataflow before reporting.

### Vulnerable code
```
sample = eval(line.strip())
```

### Evidence excerpt (context with line numbers)
```
     140:     code, duration = torch.unique_consecutive(
     141:         torch.ShortTensor(list(map(int, code_str.split()))), return_counts=True
     142:     )
     143:     code = " ".join(map(str, code.tolist()))
     144:     code = dictionary.encode_line(code, append_eos).short()
     145: 
     146:     if append_eos:
     147:         duration = torch.cat((duration, duration.new_zeros((1,))), dim=0)  # eos
     148:     duration = duration.short()
     149:     return code, duration
     150: 
     151: 
     152: def parse_manifest(manifest, dictionary):
     153:     audio_files = []
     154:     codes = []
     155:     durations = []
     156:     speakers = []
     157: 
     158:     with open(manifest) as info:
     159:         for line in info.readlines():
>>   160:             sample = eval(line.strip())
     161:             if "cpc_km100" in sample:
     162:                 k = "cpc_km100"
     163:             elif "hubert_km100" in sample:
     164:                 k = "hubert_km100"
     165:             elif "phone" in sample:
     166:                 k = "phone"
     167:             else:
     168:                 assert False, "unknown format"
     169:             code = sample[k]
     170:             code, duration = parse_code(code, dictionary, append_eos=True)
     171: 
     172:             codes.append(code)
     173:             durations.append(duration)
     174:             audio_files.append(sample["audio"])
     175:             speakers.append(sample.get("speaker", None))
     176: 
     177:     return audio_files, codes, durations, speakers
     178: 
     179: 
     180: def parse_speaker(path, method):
```

### Eligibility triggers
- `upload_markers:file`

### External attack scenario (required for Huntr)
- **Attacker control**: Explain what input the attacker controls (URL, archive, checkpoint file, request parameter, etc.).
- **Reachability**: Show how this code path is reachable in realistic deployments (API endpoint, model download helper, CLI used in a service, etc.).
- **Impact**: Explain the security impact (RCE / arbitrary file write / SSRF to internal network).

### Proof of Concept (PoC)
Provide a minimal PoC that maintainers can run to reproduce.

**Steps:**
1. 
2. 
3. 

### Scanner notes
External-facing markers detected (web/API context).

### Suggested fix
- Add validation/sanitization and reject untrusted inputs.

---
## 3. [CRITICAL] Potential Code Injection in fairseq/models/fconv.py:131

- **Severity**: `CRITICAL`
- **Type**: `Potential Code Injection`
- **Location**: `fairseq/models/fconv.py:131`
- **Detected by**: `rule_fallback`
- **Evidence score**: `87%`
- **Huntr eligibility**: `likely_osv`

### Summary
Rule-based match for Potential Code Injection. Verify dataflow before reporting.

### Vulnerable code
```
convolutions=eval(args.decoder_layers),
```

### Evidence excerpt (context with line numbers)
```
     111:             encoder_embed_dict = utils.parse_embedding(args.encoder_embed_path)
     112:             utils.print_embed_overlap(encoder_embed_dict, task.source_dictionary)
     113: 
     114:         decoder_embed_dict = None
     115:         if args.decoder_embed_path:
     116:             decoder_embed_dict = utils.parse_embedding(args.decoder_embed_path)
     117:             utils.print_embed_overlap(decoder_embed_dict, task.target_dictionary)
     118: 
     119:         encoder = FConvEncoder(
     120:             dictionary=task.source_dictionary,
     121:             embed_dim=args.encoder_embed_dim,
     122:             embed_dict=encoder_embed_dict,
     123:             convolutions=eval(args.encoder_layers),
     124:             dropout=args.dropout,
     125:             max_positions=args.max_source_positions,
     126:         )
     127:         decoder = FConvDecoder(
     128:             dictionary=task.target_dictionary,
     129:             embed_dim=args.decoder_embed_dim,
     130:             embed_dict=decoder_embed_dict,
>>   131:             convolutions=eval(args.decoder_layers),
     132:             out_embed_dim=args.decoder_out_embed_dim,
     133:             attention=eval(args.decoder_attention),
     134:             dropout=args.dropout,
     135:             max_positions=args.max_target_positions,
     136:             share_embed=args.share_input_output_embed,
     137:         )
     138:         return FConvModel(encoder, decoder)
     139: 
     140: 
     141: class FConvEncoder(FairseqEncoder):
     142:     """
     143:     Convolutional encoder consisting of `len(convolutions)` layers.
     144: 
     145:     Args:
     146:         dictionary (~fairseq.data.Dictionary): encoding dictionary
     147:         embed_dim (int, optional): embedding dimension
     148:         embed_dict (str, optional): filename from which to load pre-trained
     149:             embeddings
     150:         max_positions (int, optional): maximum supported input sequence length
     151:         convolutions (list, optional): the convolutional layer structure. Each
```

### Eligibility triggers
- `upload_markers:file`
- `cli_markers:args.`

### External attack scenario (required for Huntr)
- **Attacker control**: Explain what input the attacker controls (URL, archive, checkpoint file, request parameter, etc.).
- **Reachability**: Show how this code path is reachable in realistic deployments (API endpoint, model download helper, CLI used in a service, etc.).
- **Impact**: Explain the security impact (RCE / arbitrary file write / SSRF to internal network).

### Proof of Concept (PoC)
Provide a minimal PoC that maintainers can run to reproduce.

**Steps:**
1. 
2. 
3. 

### Scanner notes
External-facing markers detected (web/API context).

### Suggested fix
- Add validation/sanitization and reject untrusted inputs.

---
## 4. [CRITICAL] Potential Code Injection in fairseq/models/fconv.py:133

- **Severity**: `CRITICAL`
- **Type**: `Potential Code Injection`
- **Location**: `fairseq/models/fconv.py:133`
- **Detected by**: `rule_fallback`
- **Evidence score**: `87%`
- **Huntr eligibility**: `likely_osv`

### Summary
Rule-based match for Potential Code Injection. Verify dataflow before reporting.

### Vulnerable code
```
attention=eval(args.decoder_attention),
```

### Evidence excerpt (context with line numbers)
```
     113: 
     114:         decoder_embed_dict = None
     115:         if args.decoder_embed_path:
     116:             decoder_embed_dict = utils.parse_embedding(args.decoder_embed_path)
     117:             utils.print_embed_overlap(decoder_embed_dict, task.target_dictionary)
     118: 
     119:         encoder = FConvEncoder(
     120:             dictionary=task.source_dictionary,
     121:             embed_dim=args.encoder_embed_dim,
     122:             embed_dict=encoder_embed_dict,
     123:             convolutions=eval(args.encoder_layers),
     124:             dropout=args.dropout,
     125:             max_positions=args.max_source_positions,
     126:         )
     127:         decoder = FConvDecoder(
     128:             dictionary=task.target_dictionary,
     129:             embed_dim=args.decoder_embed_dim,
     130:             embed_dict=decoder_embed_dict,
     131:             convolutions=eval(args.decoder_layers),
     132:             out_embed_dim=args.decoder_out_embed_dim,
>>   133:             attention=eval(args.decoder_attention),
     134:             dropout=args.dropout,
     135:             max_positions=args.max_target_positions,
     136:             share_embed=args.share_input_output_embed,
     137:         )
     138:         return FConvModel(encoder, decoder)
     139: 
     140: 
     141: class FConvEncoder(FairseqEncoder):
     142:     """
     143:     Convolutional encoder consisting of `len(convolutions)` layers.
     144: 
     145:     Args:
     146:         dictionary (~fairseq.data.Dictionary): encoding dictionary
     147:         embed_dim (int, optional): embedding dimension
     148:         embed_dict (str, optional): filename from which to load pre-trained
     149:             embeddings
     150:         max_positions (int, optional): maximum supported input sequence length
     151:         convolutions (list, optional): the convolutional layer structure. Each
     152:             list item `i` corresponds to convolutional layer `i`. Layers are
     153:             given as ``(out_channels, kernel_width, [residual])``. Residual
```

### Eligibility triggers
- `upload_markers:file`
- `cli_markers:args.`

### External attack scenario (required for Huntr)
- **Attacker control**: Explain what input the attacker controls (URL, archive, checkpoint file, request parameter, etc.).
- **Reachability**: Show how this code path is reachable in realistic deployments (API endpoint, model download helper, CLI used in a service, etc.).
- **Impact**: Explain the security impact (RCE / arbitrary file write / SSRF to internal network).

### Proof of Concept (PoC)
Provide a minimal PoC that maintainers can run to reproduce.

**Steps:**
1. 
2. 
3. 

### Scanner notes
External-facing markers detected (web/API context).

### Suggested fix
- Add validation/sanitization and reject untrusted inputs.

---
## 5. [CRITICAL] Potential Code Injection in fairseq/models/fconv_self_att.py:115

- **Severity**: `CRITICAL`
- **Type**: `Potential Code Injection`
- **Location**: `fairseq/models/fconv_self_att.py:115`
- **Detected by**: `rule_fallback`
- **Evidence score**: `87%`
- **Huntr eligibility**: `likely_osv`

### Summary
Rule-based match for Potential Code Injection. Verify dataflow before reporting.

### Vulnerable code
```
pretrained = eval(args.pretrained)
```

### Evidence excerpt (context with line numbers)
```
      95:         parser.add_argument('--encoder-attention', type=str, metavar='EXPR',
      96:                             help='encoder attention [True, ...]')
      97:         parser.add_argument('--encoder-attention-nheads', type=int,
      98:                             help='Number of heads to use in encoder attention')
      99:         parser.add_argument('--project-input', type=str, metavar='EXPR',
     100:                             help='Use projections in self-attention [True, ...]')
     101:         parser.add_argument('--gated-attention', type=str, metavar='EXPR',
     102:                             help='Use GLU layers in self-attention projections [True, ...]')
     103:         parser.add_argument('--downsample', type=str, metavar='EXPR',
     104:                             help='Use downsampling in self-attention [True, ...]')
     105:         parser.add_argument('--pretrained-checkpoint', metavar='DIR',
     106:                             help='path to load checkpoint from pretrained model')
     107:         parser.add_argument('--pretrained', type=str, metavar='EXPR',
     108:                             help='use pretrained model when training [True, ...]')
     109:         # fmt: on
     110: 
     111:     @classmethod
     112:     def build_model(cls, args, task):
     113:         """Build a new model instance."""
     114:         trained_encoder, trained_decoder = None, None
>>   115:         pretrained = eval(args.pretrained)
     116:         if pretrained:
     117:             logger.info("loading pretrained model")
     118:             if not os.path.exists(args.pretrained_checkpoint):
     119:                 new_pretrained_checkpoint = os.path.join(
     120:                     args.data, args.pretrained_checkpoint
     121:                 )
     122:                 if os.path.exists(new_pretrained_checkpoint):
     123:                     args.pretrained_checkpoint = new_pretrained_checkpoint
     124:             trained_model = checkpoint_utils.load_model_ensemble(
     125:                 filenames=[args.pretrained_checkpoint],
     126:                 task=task,
     127:             )[0][0]
     128:             trained_decoder = list(trained_model.children())[1]
     129:             trained_encoder = list(trained_model.children())[0]
     130: 
     131:             # freeze pretrained model
     132:             for param in trained_decoder.parameters():
     133:                 param.requires_grad = False
     134:             for param in trained_encoder.parameters():
     135:                 param.requires_grad = False
```

### Eligibility triggers
- `upload_markers:file`
- `cli_markers:args.`

### External attack scenario (required for Huntr)
- **Attacker control**: Explain what input the attacker controls (URL, archive, checkpoint file, request parameter, etc.).
- **Reachability**: Show how this code path is reachable in realistic deployments (API endpoint, model download helper, CLI used in a service, etc.).
- **Impact**: Explain the security impact (RCE / arbitrary file write / SSRF to internal network).

### Proof of Concept (PoC)
Provide a minimal PoC that maintainers can run to reproduce.

**Steps:**
1. 
2. 
3. 

### Scanner notes
External-facing markers detected (web/API context).

### Suggested fix
- Add validation/sanitization and reject untrusted inputs.

---
## 6. [CRITICAL] Potential Code Injection in fairseq/models/text_to_speech/hub_interface.py:23

- **Severity**: `CRITICAL`
- **Type**: `Potential Code Injection`
- **Location**: `fairseq/models/text_to_speech/hub_interface.py:23`
- **Detected by**: `rule_fallback`
- **Evidence score**: `82%`
- **Huntr eligibility**: `likely_osv`

### Summary
Rule-based match for Potential Code Injection. Verify dataflow before reporting.

### Vulnerable code
```
self.model.eval()
```

### Evidence excerpt (context with line numbers)
```
       3: # This source code is licensed under the MIT license found in the
       4: # LICENSE file in the root directory of this source tree.
       5: 
       6: import logging
       7: import random
       8: from pathlib import Path
       9: from typing import Dict, Optional, Tuple
      10: 
      11: import torch
      12: import torch.nn as nn
      13: 
      14: logger = logging.getLogger(__name__)
      15: 
      16: 
      17: class TTSHubInterface(nn.Module):
      18:     def __init__(self, cfg, task, model):
      19:         super().__init__()
      20:         self.cfg = cfg
      21:         self.task = task
      22:         self.model = model
>>    23:         self.model.eval()
      24: 
      25:         self.update_cfg_with_data_cfg(self.cfg, self.task.data_cfg)
      26:         self.generator = self.task.build_generator([self.model], self.cfg)
      27: 
      28:     @classmethod
      29:     def phonemize(
      30:         cls,
      31:         text: str,
      32:         lang: Optional[str],
      33:         phonemizer: Optional[str] = None,
      34:         preserve_punct: bool = False,
      35:         to_simplified_zh: bool = False,
      36:     ):
      37:         if to_simplified_zh:
      38:             import hanziconv
      39: 
      40:             text = hanziconv.HanziConv.toSimplified(text)
      41: 
      42:         if phonemizer == "g2p":
      43:             import g2p_en
```

### Eligibility triggers
- `upload_markers:file`

### External attack scenario (required for Huntr)
- **Attacker control**: Explain what input the attacker controls (URL, archive, checkpoint file, request parameter, etc.).
- **Reachability**: Show how this code path is reachable in realistic deployments (API endpoint, model download helper, CLI used in a service, etc.).
- **Impact**: Explain the security impact (RCE / arbitrary file write / SSRF to internal network).

### Proof of Concept (PoC)
Provide a minimal PoC that maintainers can run to reproduce.

**Steps:**
1. 
2. 
3. 

### Scanner notes
External-facing markers detected (web/API context).

### Suggested fix
- Add validation/sanitization and reject untrusted inputs.
