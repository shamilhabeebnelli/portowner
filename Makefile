CXX ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra

portowner: portowner.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<

test: portowner.cpp test_portowner.cpp
	$(CXX) $(CXXFLAGS) -Wno-unused-function -o test_portowner test_portowner.cpp
	./test_portowner

install: portowner
	install -m 0755 portowner $(DESTDIR)/usr/local/bin/portowner

clean:
	rm -f portowner test_portowner

.PHONY: test install clean
