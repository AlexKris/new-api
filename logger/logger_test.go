package logger

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type blockedLogWriter struct {
	destination io.Writer
	entered     chan struct{}
	release     chan struct{}
}

func (writer *blockedLogWriter) Write(data []byte) (int, error) {
	writer.entered <- struct{}{}
	<-writer.release
	return writer.destination.Write(data)
}

func setupLoggerFileFixture(t *testing.T) (string, *os.File) {
	t.Helper()
	setupLogLock.Lock()
	previousCount, previousWorking := logCount, setupLogWorking
	logCount, setupLogWorking = 0, false
	setupLogLock.Unlock()
	currentLogPathMu.Lock()
	previousPath, previousFile := currentLogPath, currentLogFile
	currentLogPath, currentLogFile = "", nil
	currentLogPathMu.Unlock()
	common.LogWriterMu.Lock()
	previousWriter, previousErrorWriter := gin.DefaultWriter, gin.DefaultErrorWriter
	gin.DefaultWriter, gin.DefaultErrorWriter = io.Discard, io.Discard
	common.LogWriterMu.Unlock()
	previousDir := common.LogDir
	dir := t.TempDir()
	common.LogDir = &dir
	SetupLogger()
	currentLogPathMu.RLock()
	file := currentLogFile
	currentLogPathMu.RUnlock()
	t.Cleanup(func() {
		currentLogPathMu.Lock()
		fileToClose := currentLogFile
		currentLogPath, currentLogFile = previousPath, previousFile
		currentLogPathMu.Unlock()
		common.LogWriterMu.Lock()
		gin.DefaultWriter, gin.DefaultErrorWriter = previousWriter, previousErrorWriter
		if fileToClose != nil {
			require.NoError(t, fileToClose.Close())
		}
		common.LogWriterMu.Unlock()
		common.LogDir = previousDir
		setupLogLock.Lock()
		logCount, setupLogWorking = previousCount, previousWorking
		setupLogLock.Unlock()
	})
	require.NotNil(t, file)
	return dir, file
}

func TestConcurrentLogWritesCrossRotationThresholdWithoutLosingEntries(t *testing.T) {
	_, oldFile := setupLoggerFileFixture(t)
	oldPath := GetCurrentLogPath()
	newDir := t.TempDir()
	common.LogDir = &newDir
	barrier := &blockedLogWriter{destination: oldFile, entered: make(chan struct{}, 4), release: make(chan struct{})}
	common.LogWriterMu.Lock()
	gin.DefaultWriter, gin.DefaultErrorWriter = barrier, barrier
	common.LogWriterMu.Unlock()
	setupLogLock.Lock()
	logCount = maxLogCount - 1
	setupLogLock.Unlock()
	var workers sync.WaitGroup
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(barrier.release) }) }
	defer func() {
		release()
		workers.Wait()
		require.Eventually(t, func() bool {
			setupLogLock.Lock()
			working := setupLogWorking
			setupLogLock.Unlock()
			return !working
		}, 5*time.Second, time.Millisecond)
	}()
	ctx := context.WithValue(context.Background(), common.RequestIdKey, "rotation-request")
	for _, entry := range []struct {
		message string
		write   func(context.Context, string)
	}{
		{"info-before-rotation", LogInfo},
		{"warn-before-rotation", func(ctx context.Context, msg string) { LogWarn(ctx, msg) }},
		{"error-before-rotation", LogError},
		{"second-info-before-rotation", LogInfo},
	} {
		workers.Add(1)
		go func() {
			defer workers.Done()
			entry.write(ctx, entry.message)
		}()
	}
	for range 4 {
		select {
		case <-barrier.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("concurrent log writer did not reach the barrier")
		}
	}
	release()
	workers.Wait()
	require.Eventually(t, func() bool {
		setupLogLock.Lock()
		working := setupLogWorking
		setupLogLock.Unlock()
		return !working && filepath.Dir(GetCurrentLogPath()) == newDir
	}, 5*time.Second, time.Millisecond)
	setupLogLock.Lock()
	remainingCount := logCount
	setupLogLock.Unlock()
	assert.Equal(t, 2, remainingCount, "the four completed writes cross the threshold once and retain the two later counts")
	data, err := os.ReadFile(oldPath)
	require.NoError(t, err)
	for _, entry := range []string{
		"[INFO]", "[WARN]", "[ERR]", "| rotation-request | info-before-rotation \n",
		"| rotation-request | warn-before-rotation \n", "| rotation-request | error-before-rotation \n",
		"| rotation-request | second-info-before-rotation \n",
	} {
		assert.Contains(t, string(data), entry)
	}
	assert.Equal(t, 4, strings.Count(string(data), "| rotation-request |"))
	_, err = oldFile.WriteString("closed file probe")
	assert.ErrorIs(t, err, os.ErrClosed)
	LogInfo(ctx, "after-rotation")
	data, err = os.ReadFile(GetCurrentLogPath())
	require.NoError(t, err)
	assert.Contains(t, string(data), "| rotation-request | after-rotation \n")
	assert.NotContains(t, string(data), "before-rotation")
}

func TestSetupLoggerPreservesAnAlreadyClaimedRotation(t *testing.T) {
	_, oldFile := setupLoggerFileFixture(t)
	oldPath := GetCurrentLogPath()
	newDir := t.TempDir()
	common.LogDir = &newDir
	setupLogLock.Lock()
	setupLogWorking = true // A threshold-triggered rotation has been claimed but has not run yet.
	setupLogLock.Unlock()
	defer func() {
		setupLogLock.Lock()
		setupLogWorking = false
		setupLogLock.Unlock()
	}()
	SetupLogger()
	assert.Equal(t, oldPath, GetCurrentLogPath(), "another setup cannot replace the claimed rotation's file")
	_, err := oldFile.WriteString("entry while rotation is queued\n")
	assert.NoError(t, err, "a rejected setup must not close the current writer")
	setupLogLock.Lock()
	working := setupLogWorking
	setupLogLock.Unlock()
	assert.True(t, working, "a rejected setup cannot clear the owner's rotation claim")
}

func TestSetupLoggerKeepsInflightWriterOpenUntilReplacement(t *testing.T) {
	_, oldFile := setupLoggerFileFixture(t)
	oldPath := GetCurrentLogPath()
	barrier := &blockedLogWriter{destination: oldFile, entered: make(chan struct{}, 1), release: make(chan struct{})}
	common.LogWriterMu.Lock()
	gin.DefaultWriter = barrier
	common.LogWriterMu.Unlock()
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(barrier.release) }) }
	logged := make(chan struct{})
	go func() {
		LogInfo(nil, "in-flight-before-replacement")
		close(logged)
	}()
	defer func() { release(); <-logged }()
	select {
	case <-barrier.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight log did not reach the writer barrier")
	}
	newDir := t.TempDir()
	common.LogDir = &newDir
	setupDone := make(chan struct{})
	go func() { SetupLogger(); close(setupDone) }()
	defer func() { release(); <-setupDone }()
	require.Eventually(t, func() bool {
		return filepath.Dir(GetCurrentLogPath()) == newDir
	}, 5*time.Second, time.Millisecond)
	_, err := oldFile.WriteString("writer remains open during replacement\n")
	require.NoError(t, err)
	SetupLogger() // Rejected while the first setup waits for the in-flight writer.
	release()
	<-setupDone
	data, err := os.ReadFile(oldPath)
	require.NoError(t, err)
	assert.Contains(t, string(data), "in-flight-before-replacement")
	assert.Contains(t, string(data), "writer remains open during replacement")
	_, err = oldFile.WriteString("closed file probe")
	assert.ErrorIs(t, err, os.ErrClosed)
	LogError(nil, "error-after-replacement")
	data, err = os.ReadFile(GetCurrentLogPath())
	require.NoError(t, err)
	assert.Contains(t, string(data), "[ERR]")
	assert.Contains(t, string(data), "error-after-replacement")
	assert.NotContains(t, string(data), "in-flight-before-replacement")
}
