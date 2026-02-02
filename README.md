# 지능형 DOM 분석 기반 DAST 스캐너 (웹 취약점 자동 진단 도구)

## 프로젝트 개요 (Introduction)
이 프로젝트는 기존 상용 웹 취약점 진단 도구(DAST)들이 가진 높은 오탐율'과 중복 페이지 반복 스캔의 비효율성을 개선하기 위해 개발되었습니다.
단순 URL 기준이 아닌, 웹 페이지의 DOM(Document Object Model) 구조를 분석하여 중복을 식별하고, 불필요한 트래픽을 줄여 진단 효율을 획기적으로 높인 자동화 도구입니다.

## 핵심 기능 (Key Features)
- DOM 기반 중복 제거 (Deduplication): URL이 다르더라도 페이지의 DOM 구조(Fingerprint)가 유사하면 중복으로 판단하여 스캔을 건너뜁니다. (진단 속도 30% 이상 향상)
- Fast-Fail 전략: 단일 페이지에서 취약점이 발견되면 즉시 다음 대상으로 넘어가 불필요한 공격을 중단합니다.
- 자동 검증 및 2차 검증 생략: 도구가 공격(Exploit) 수행 후 반응까지 자동으로 확인하므로, 사용자가 수동으로 2차 검증을 할 필요가 없습니다.
- 주요 탐지 항목:
  - Reflected XSS (크로스 사이트 스크립팅)
  - SQL Injection (Error-based / Boolean-based)

## 기술 스택 (Tech Stack)
- Language: Python 3.9+
- Libraries: Requests, BeautifulSoup4, Selenium(Optional)
- Architecture: Pre-processor (Crawler) -> Detection Engine (Scanner) -> Reporter

## 설치 및 사용법 (Installation & Usage)
1. 리포지토리 복제 (Clone)
   ```bash
   git clone [https://github.com/JaeUk0205/Production-of-paper-tools-from-January-to-March-26.git](https://github.com/JaeUk0205/Production-of-paper-tools-from-January-to-March-26.git)
