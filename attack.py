"""
Project: Intelligent DOM-based DAST Scanner
Author: Cho Jae-wook
Description: 
  이 도구는 웹 페이지의 DOM 구조를 분석하여 중복된 페이지를 식별하고(Deduplication),
  불필요한 스캔을 줄여 진단 효율을 높인 자동화 취약점 진단 도구입니다.
  (XSS, SQL Injection 탐지 지원)
"""

import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin
import urllib3
import hashlib
import time

# HTTPS 경고 메시지 무시
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ==========================================
# [사용자 설정 구역] - 실행 전 본인 환경에 맞게 수정하세요!
# ==========================================
# 테스트할 대상 사이트 주소 (예: DVWA 로컬 환경)
base_url = "http://127.0.0.1/dvwa/"

# [중요] 로그인 후 발급받은 쿠키 값을 입력해야 합니다.
# 사용법: F12 > Application > Cookies 에서 PHPSESSID 확인
target_phpsessid = ''  # 예: '33b46dr445pts317bf3bs68fd6'
target_security = 'medium'

# 페이로드 파일 경로
xss_file = "payloads.txt"
sql_file = "sql_payloads.txt"
# ==========================================

# 파일 로드 함수
def load_payloads(filename):
    try:
        with open(filename, "r", encoding="utf-8") as f:
            return [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"[!] 경고: {filename} 파일을 찾을 수 없습니다. 기본 페이로드만 사용합니다.")
        return ["<script>alert(1)</script>", "' OR 1=1#"]

xss_payloads = load_payloads(xss_file)
sql_payloads = load_payloads(sql_file)
all_payloads = xss_payloads + sql_payloads

# 세션 설정
sess = requests.Session()
# 사용자가 입력한 쿠키 값이 있을 때만 업데이트
if target_phpsessid:
    sess.cookies.update({'PHPSESSID': target_phpsessid, 'security': target_security})
sess.headers.update({'User-Agent': 'Mozilla/5.0 (Intelligent DAST Scanner v1.0)'})

# DOM 구조 해시 함수 (핵심 로직)
def get_dom_fingerprint(soup):
    # 태그의 순서와 구조만 추출하여 해시값 생성 (텍스트 내용 무시)
    tags = "".join([tag.name for tag in soup.find_all(True)])
    return hashlib.md5(tags.encode()).hexdigest()

# 메인 로직 변수 초기화
visited_urls = set()
visited_doms = set() # DOM 중복 확인용
queue = [base_url]

start_time = time.time()
vuln_count = 0

print(f"[*] 지능형 DAST 진단 시작 (Target: {base_url})")
print("[*] DOM 구조 분석 기반 중복 제거 모드: ON")
print("-" * 50)

try:
    while queue:
        current_url = queue.pop(0)
        
        if current_url in visited_urls: continue
        visited_urls.add(current_url)

        try:
            res = sess.get(current_url, timeout=5)
            soup = BeautifulSoup(res.text, "html.parser")
            
            # [진단 1] 로그인 풀림 감지
            page_title = soup.title.string if soup.title else "No Title"
            if "login" in page_title.lower():
                print(f"\n[!!!] 경고: 세션이 만료되었습니다. (현재 위치: {current_url})")
                print(" -> 쿠키(PHPSESSID) 값을 갱신해주세요.")
                break 

            # [핵심 기능] DOM 구조 기반 중복 제거
            # URL이 달라도 페이지 구조가 같으면 스캔 건너뜀
            dom_hash = get_dom_fingerprint(soup)
            if dom_hash in visited_doms:
                print(f"   [Skip] 중복된 DOM 구조 발견 (Hash: {dom_hash[:8]}...) -> 스캔 제외")
                continue
            visited_doms.add(dom_hash)

            print(f"[탐색] {current_url} (Title: {page_title})")

            # 링크 수집 (크롤링)
            link_count = 0
            for a_tag in soup.find_all("a", href=True):
                full_link = urljoin(current_url, a_tag["href"])
                
                # 로그아웃 링크 회피
                if "logout" in full_link.lower():
                    continue
                
                # 외부 사이트 제외 및 큐 추가
                if base_url in full_link and full_link not in visited_urls and full_link not in queue:
                    queue.append(full_link)
                    link_count += 1
            
            # 공격 수행 로직
            forms = soup.find_all("form")
            for form in forms:
                action = urljoin(current_url, form.attrs.get("action", ""))
                method = form.attrs.get("method", "get").lower()
                inputs = [tag.attrs.get("name") for tag in form.find_all(["input", "textarea"]) 
                          if tag.attrs.get("name") and tag.attrs.get("type") not in ["submit", "button"]]
                
                if not inputs: continue
                
                print(f"   [!] 공격 벡터 식별: {action} (Params: {inputs})")
                
                for input_name in inputs:
                    for code in all_payloads:
                        data = {input_name: code, 'Submit': 'Submit', 'Login': 'Login'}
                        
                        try:
                            if method == "post":
                                req = sess.post(action, data=data, timeout=3)
                            else:
                                req = sess.get(action, params=data, timeout=3)
                            
                            # 취약점 탐지 시그니처 확인
                            if code in req.text or "mysql" in req.text.lower():
                                print(f"      >>> [취약점 발견!!] Param: {input_name} / Payload: {code}")
                                vuln_count += 1
                        except Exception:
                            pass # 타임아웃 등 에러 무시하고 계속 진행

        except Exception as e:
            print(f"[에러] 연결 실패: {e}")

except KeyboardInterrupt:
    print("\n[중단] 사용자에 의해 중단되었습니다.")

# 결과 리포트
end_time = time.time()
m, s = divmod(end_time - start_time, 60)
print("\n" + "="*30)
print(f" [진단 결과 리포트]")
print(f" 총 탐색 페이지: {len(visited_urls)}")
print(f" DOM 분석 횟수: {len(visited_doms)}")
print(f" 발견된 취약점: {vuln_count}")
print(f" 소요 시간: {int(m)}분 {int(s)}초")
print("="*30)