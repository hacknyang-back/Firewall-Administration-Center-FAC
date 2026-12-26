# 그림의 출처 / Where the pictures come from

| 항목 / Item | 값 / Value |
| --- | --- |
| 원본 / Source | `docs/brand/aegis-card.webp` (300×300): HackNyang 홈페이지의 Aegis 카드 그림. https://hacknyang-back.github.io/img/face/aegis.webp 에서 2026-12-26에 받았습니다 |
| 만든 방법 / How the pictures were made | `python3 scripts/brand_crop.py`가 홈페이지와 같은 굵기와 색(`#f2545b`, `#3b2519`)의 둥근 테두리를 두르고 줄입니다. 그림은 다시 그리거나 색을 바꾸지 않았습니다. 탭 아이콘만 얼굴을 가까이 잡았습니다(`FACE`, 위의 8px은 테두리에 가려집니다) |
| 권리 / Rights | HackNyang. Apache-2.0에 들어 있지 않습니다(`BRAND.md`) |

## SHA-256

| 파일 | SHA-256 |
| --- | --- |
| `docs/brand/aegis-card.webp` | `719a11fdc17296f96b76e854ae6751a437916017d00c38ed786713b260a4afe0` |
| `docs/brand/aegis.png` | `037e4d01ec6dcf37a9b9c02f819632f386b9c72d4bfb0edaab81768e8bb07bcc` |
| `frontend/img/aegis-176.png` | `0b6cec2c547517b68b4e846c4640242aec12c10186227bc7664ef4a0b3339782` |
| `frontend/img/aegis-352.png` | `037e4d01ec6dcf37a9b9c02f819632f386b9c72d4bfb0edaab81768e8bb07bcc` |
| `frontend/img/aegis-32.png` | `f151c41a5261ddfc0a6e87b5f478833159e7f162662136b892ce3de1ee6ac4d0` |
| `frontend/img/aegis-tab-64.png` | `b0caafbb7fca22b2861fcad15ad6d2d170b6d720251c9631e7bbeb04953db552` |

PNG 파일의 바이트는 Pillow 버전에 따라 다를 수 있습니다. 위의 값은 Pillow 9.0.1(Ubuntu 22.04의 `python3-pil`)로 만든 것입니다.

## 화면 사진

v0.5.1의 `docs/screenshots/readme/`는 **새로 찍은 것이 아닙니다.** 실습망(root 권한과 Suricata)이 없는 컴퓨터에서 만들었기 때문에, v0.5.0의 사진에서 마스코트가 있는 자리만 새 앱이 그린 모습으로 바꿨습니다. 바꾸기 전에 같은 자리를 옛 앱으로 그려 저장된 사진과 맞는지 확인했습니다. 실습 화면의 방화벽 아이콘과 `design-dense.webp`의 바로가기 그림은 새 그림을 줄여 그 자리에 넣었습니다. `trust.webp`만 새로 찍었습니다. 화면의 수치와 버전 표시 밖의 내용은 v0.5.0의 것입니다.

`docs/ui/`, `docs/screenshots/`의 옛 사진과 `docs/verification/evidence/`는 지난 버전의 기록이라 옛 마스코트가 그대로 있습니다.
