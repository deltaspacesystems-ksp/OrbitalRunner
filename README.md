# Orbital Runner

Eksperymentalna aplikacja diagnostyczna dla iPhone’a. Wersja 0.1 testuje operację zapisu bufora Metal i sprawdza wybrane pliki lokalnej instalacji Astroneer ze Steam. Nie zawiera gry ani środowiska uruchomieniowego Windows. Nie uruchamia EXE.

## Budowanie

W GitHub Actions wybierz Orbital Runner IPA → Run workflow → main. Po udanym przebiegu pobierz artefakt OrbitalRunner-iOS i rozpakuj ZIP. IPA ma podpis ad hoc na potrzeby pakowania. Do instalacji potrzebny jest podpis zapewniony przez obsługiwany instalator. Na macOS z Xcode komenda „bash build.sh” wykonuje ten sam proces.

## Test

Test GPU działa bez plików gry. Opcjonalnie wskaż w aplikacji folder ASTRONEER zawierający Astro i Engine. Aplikacja otwiera folder tylko do odczytu. Oczekuje 64-bitowego nagłówka PE, sprawdza rozmiar głównego PAK względem kompilacji 27271880 i szuka biblioteki Steamworks v151. Zgodność rozmiaru nie potwierdza pełnej integralności. Test Metal nie sprawdza translacji DirectX ani JIT.

## Wymagania kolejnego etapu

Plik Astro/Binaries/Win64/Astro-Win64-Shipping.exe to AMD64. Bezpośrednio importuje m.in. DXGI, D3D11, D3DCompiler_43, XAudio/XAPOFX, XInput i VC Runtime 140. Importy opóźnione obejmują Steam API, PhysX, Media Foundation i D3D12. Wymagają weryfikacji podczas rzeczywistego startu. Potrzebne są translacja x86-64 na ARM64, obsługa Win32 i mapowanie Direct3D na Metal.
