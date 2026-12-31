/*
rexdr - DNS Behavioral Intelligence Engine
sniffer/lookups.go - Matches DNS answers to their questions

Author  : Rayyan Umair
Date    : 2026-12-30
Purpose : A lookup is two packets. This joins them into one event that names
          the client, the question and how it was answered. A question that
          is not answered within answerTimeout is reported as NORESPONSE:
          a client asking a blocked or dead server is worth seeing too.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"Hunt the whisper."

--- Part of the REXDR platform. ---
*/

package main

import "time"

const (
	noResponse    = "NORESPONSE"
	answerTimeout = 5 * time.Second
	maxWaiting    = 50000 // a flood of questions must not exhaust memory
)

type waitingLookup struct {
	event map[string]interface{}
	since time.Time
}

type lookups struct {
	waiting map[string]waitingLookup
	report  func(map[string]interface{})
}

func newLookups(report func(map[string]interface{})) *lookups {
	return &lookups{waiting: make(map[string]waitingLookup), report: report}
}

// asked remembers a question. A client repeating it before the answer arrives is the same lookup.
func (l *lookups) asked(key string, event map[string]interface{}, now time.Time) {
	if _, repeated := l.waiting[key]; repeated {
		return
	}
	if len(l.waiting) >= maxWaiting {
		l.report(event)
		return
	}
	l.waiting[key] = waitingLookup{event: event, since: now}
}

// answered reports the lookup with its answer, at the time it was asked. An answer
// whose question was not seen (capture started in between) is reported by itself.
func (l *lookups) answered(key string, answer map[string]interface{}) {
	if question, found := l.waiting[key]; found {
		delete(l.waiting, key)
		answer["timestamp"] = question.event["timestamp"]
	}
	l.report(answer)
}

// expire reports the questions nobody answered.
func (l *lookups) expire(now time.Time) {
	for key, question := range l.waiting {
		if now.Sub(question.since) >= answerTimeout {
			delete(l.waiting, key)
			l.report(question.event)
		}
	}
}
